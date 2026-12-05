//! Stateful sequence (CEP) rules.
//!
//! A sequence rule declares ordered steps instead of one event's conditions.
//! The tracker remembers how far one correlation key advanced, so a rule can
//! match "authentication failures, then a download" without adding stateful
//! code to the declarative evaluator.
//!
//! The state is deliberately small and bounded:
//!
//! * one entry per `(rule id, correlation key)`,
//! * entries older than the rule's `within_ms` are dropped on the next
//!   observation,
//! * the map cannot exceed [`MAX_IN_FLIGHT`] entries.
//!
//! Correlation keys come from the event's `context_id`, or its process id when
//! no context is present. An event with neither never advances a sequence:
//! correlating unrelated events would fabricate evidence.

use crate::condition::{evaluate_condition, ConditionTrace};
use crate::evaluation::RuleMatch;
use crate::model::Rule;
use securitai_core::SecurityEvent;
use std::collections::HashMap;

/// Upper bound on in-flight sequence progress across all rules.
pub const MAX_IN_FLIGHT: usize = 2_048;

#[derive(Debug, Clone)]
struct Progress {
    /// Index of the next expected step.
    step: usize,
    started_at: i64,
    last_seen: i64,
    /// Traces of the steps that already matched, in order.
    traces: Vec<ConditionTrace>,
}

/// Remembers how far each correlation key advanced in each sequence rule.
#[derive(Debug)]
pub struct SequenceTracker {
    in_flight: HashMap<String, Progress>,
    completed: u64,
    expired: u64,
    abandoned: u64,
    max_in_flight: usize,
}

impl Default for SequenceTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl SequenceTracker {
    pub fn new() -> Self {
        Self {
            in_flight: HashMap::new(),
            completed: 0,
            expired: 0,
            abandoned: 0,
            max_in_flight: MAX_IN_FLIGHT,
        }
    }

    /// Number of rules currently waiting for their next step.
    pub fn in_flight(&self) -> usize {
        self.in_flight.len()
    }

    /// Sequences that reached their last step.
    pub fn completed(&self) -> u64 {
        self.completed
    }

    /// Progress entries dropped because the window elapsed.
    pub fn expired(&self) -> u64 {
        self.expired
    }

    /// Progress entries dropped because the memory bound was reached.
    pub fn abandoned(&self) -> u64 {
        self.abandoned
    }

    /// Observes one event and returns a match when the sequence completes.
    ///
    /// A completed sequence is reported once; the entry is removed, so the
    /// same keys must be observed again before the rule can fire again.
    pub fn observe(&mut self, rule: &Rule, event: &SecurityEvent, now: i64) -> Option<RuleMatch> {
        let sequence = rule.sequence.as_ref()?;
        let key = correlation_key(event)?;
        let map_key = format!("{}\u{1}{key}", rule.id);

        let mut resumed = None;
        if let Some(progress) = self.in_flight.remove(&map_key) {
            if now.saturating_sub(progress.started_at) <= sequence.within_ms {
                resumed = Some(progress);
            } else {
                self.expired += 1;
            }
        }

        if let Some(progress) = resumed {
            // An event that continues the expected step advances it. An event
            // that does not may still start a fresh sequence; when it does
            // neither, the progress is put back unchanged, so one unrelated
            // event cannot erase it.
            let trace = evaluate_condition(&sequence.steps[progress.step], event);
            if trace.matched {
                let mut traces = progress.traces;
                traces.push(trace);
                return self.advance(
                    rule,
                    sequence.steps.len(),
                    map_key,
                    progress.step + 1,
                    progress.started_at,
                    now,
                    traces,
                );
            }
            let first = evaluate_condition(&sequence.steps[0], event);
            if first.matched {
                return self.advance(
                    rule,
                    sequence.steps.len(),
                    map_key,
                    1,
                    now,
                    now,
                    vec![first],
                );
            }
            self.in_flight.insert(map_key, progress);
            return None;
        }

        let first = evaluate_condition(&sequence.steps[0], event);
        if !first.matched {
            return None;
        }
        self.advance(
            rule,
            sequence.steps.len(),
            map_key,
            1,
            now,
            now,
            vec![first],
        )
    }

    /// Records the next expected step, or reports the completed sequence.
    #[allow(clippy::too_many_arguments)]
    fn advance(
        &mut self,
        rule: &Rule,
        total_steps: usize,
        map_key: String,
        step: usize,
        started_at: i64,
        now: i64,
        traces: Vec<ConditionTrace>,
    ) -> Option<RuleMatch> {
        if step == total_steps {
            self.completed += 1;
            return Some(RuleMatch {
                rule_id: rule.id.clone(),
                rule_name: rule.name.clone(),
                version: rule.version,
                priority: rule.priority,
                risk_score: rule.risk_score,
                severity: rule.severity,
                action: rule.action,
                matched_conditions: traces.len(),
                total_conditions: total_steps,
                traces,
            });
        }
        self.remember(map_key, step, started_at, now, traces);
        None
    }

    fn remember(
        &mut self,
        key: String,
        step: usize,
        started_at: i64,
        now: i64,
        traces: Vec<ConditionTrace>,
    ) {
        if self.in_flight.len() >= self.max_in_flight && !self.in_flight.contains_key(&key) {
            // Drop the least recently seen entry instead of growing without
            // bound; the loss is counted so status can show it.
            if let Some(stale) = self
                .in_flight
                .iter()
                .min_by_key(|(_, progress)| progress.last_seen)
                .map(|(key, _)| key.clone())
            {
                self.in_flight.remove(&stale);
                self.abandoned += 1;
            }
        }
        self.in_flight.insert(
            key,
            Progress {
                step,
                started_at,
                last_seen: now,
                traces,
            },
        );
    }
}

/// Correlation key of an event, or `None` when it has no stable identity.
fn correlation_key(event: &SecurityEvent) -> Option<String> {
    if let Some(context) = event.context_id.as_deref() {
        if !context.is_empty() {
            return Some(format!("ctx:{context}"));
        }
    }
    event.subject.process_id.map(|pid| format!("pid:{pid}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Condition, ConditionOp, MatchMode, RuleAction, RuleMetadata, SequenceSpec};
    use securitai_core::{EventSource, EventType, Severity};
    use serde_json::json;

    fn rule() -> Rule {
        Rule {
            id: "test.sequence".into(),
            name: "Two-step sequence".into(),
            version: 1,
            description: None,
            enabled: true,
            priority: 10,
            event_types: vec![EventType::FileCreated, EventType::ProcessExecution],
            match_mode: MatchMode::All,
            conditions: vec![],
            risk_score: 80,
            severity: Severity::High,
            action: RuleAction::Block,
            metadata: RuleMetadata::default(),
            integrity: None,
            sequence: Some(SequenceSpec {
                within_ms: 5_000,
                steps: vec![
                    Condition::new("features.path", ConditionOp::EndsWith, json!(".zip")),
                    Condition::new("features.path", ConditionOp::EndsWith, json!(".sh")),
                ],
            }),
        }
    }

    fn event(path: &str, context: &str) -> SecurityEvent {
        SecurityEvent::new(EventSource::Endpoint, EventType::FileCreated)
            .with_feature("path", path)
            .with_context_id(context)
    }

    #[test]
    fn completes_in_order_inside_the_window() {
        let mut tracker = SequenceTracker::new();
        assert!(tracker
            .observe(&rule(), &event("/tmp/a.zip", "ctx"), 1_000)
            .is_none());
        assert_eq!(tracker.in_flight(), 1);
        let matched = tracker
            .observe(&rule(), &event("/tmp/a.sh", "ctx"), 2_000)
            .expect("sequence should complete");
        assert_eq!(matched.rule_id, "test.sequence");
        assert_eq!(matched.matched_conditions, 2);
        assert_eq!(tracker.completed(), 1);
        assert_eq!(tracker.in_flight(), 0);
    }

    #[test]
    fn an_out_of_order_event_restarts_the_sequence() {
        let mut tracker = SequenceTracker::new();
        assert!(tracker
            .observe(&rule(), &event("/tmp/a.zip", "ctx"), 1_000)
            .is_none());
        assert!(tracker
            .observe(&rule(), &event("/tmp/notes.txt", "ctx"), 1_500)
            .is_none());
        // An unrelated event does not erase the progress; the next `.sh`
        // still completes the sequence.
        assert_eq!(tracker.in_flight(), 1);
        assert!(tracker
            .observe(&rule(), &event("/tmp/a.sh", "ctx"), 2_000)
            .is_some());
    }

    #[test]
    fn an_expired_window_drops_the_progress() {
        let mut tracker = SequenceTracker::new();
        assert!(tracker
            .observe(&rule(), &event("/tmp/a.zip", "ctx"), 1_000)
            .is_none());
        assert!(tracker
            .observe(&rule(), &event("/tmp/a.sh", "ctx"), 10_000)
            .is_none());
        assert_eq!(tracker.expired(), 1);
        assert_eq!(tracker.completed(), 0);
    }

    #[test]
    fn different_contexts_do_not_mix() {
        let mut tracker = SequenceTracker::new();
        assert!(tracker
            .observe(&rule(), &event("/tmp/a.zip", "one"), 1_000)
            .is_none());
        assert!(tracker
            .observe(&rule(), &event("/tmp/a.sh", "two"), 1_200)
            .is_none());
        assert_eq!(tracker.completed(), 0);
    }

    #[test]
    fn events_without_a_key_never_advance() {
        let mut tracker = SequenceTracker::new();
        let unkeyed = SecurityEvent::new(EventSource::Endpoint, EventType::FileCreated)
            .with_feature("path", "/tmp/a.zip");
        assert!(tracker.observe(&rule(), &unkeyed, 1_000).is_none());
        assert_eq!(tracker.in_flight(), 0);
    }

    #[test]
    fn the_priority_order_is_preserved_in_the_match() {
        let mut tracker = SequenceTracker::new();
        tracker.observe(&rule(), &event("/tmp/a.zip", "ctx"), 1_000);
        let matched = tracker
            .observe(&rule(), &event("/tmp/a.sh", "ctx"), 2_000)
            .unwrap();
        assert_eq!(matched.priority, 10);
        assert_eq!(matched.action, RuleAction::Block);
    }
}
