//! Rule set storage and evaluation.
//!
//! The rule set keeps an index from event type to rule positions so evaluation
//! cost is proportional to the rules relevant to an event, not to the size of
//! the whole rule library.

use crate::condition::ConditionTrace;
use crate::conflict::{detect_conflicts, RuleConflict};
use crate::model::{Condition, MatchMode, Rule, RuleAction, RuleError};
use securitai_core::hash::sha256_hex;
use securitai_core::{EventType, Evidence, SecurityEvent, Severity};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

/// One rule that matched an event.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RuleMatch {
    pub rule_id: String,
    pub rule_name: String,
    pub version: u32,
    pub priority: i32,
    pub risk_score: u8,
    pub severity: Severity,
    pub action: RuleAction,
    pub matched_conditions: usize,
    pub total_conditions: usize,
    pub traces: Vec<ConditionTrace>,
}

impl RuleMatch {
    pub fn weight(&self) -> f32 {
        (self.risk_score as f32 / 100.0).clamp(0.0, 1.0)
    }

    pub fn evidence(&self) -> Evidence {
        let detail = if self.traces.is_empty() {
            format!("rule '{}' matched every {} event", self.rule_name, "")
                .trim()
                .to_string()
        } else {
            format!(
                "rule '{}' matched {} condition(s): {}",
                self.rule_name,
                self.matched_conditions,
                self.traces
                    .iter()
                    .filter(|trace| trace.matched)
                    .map(|trace| trace.detail.clone())
                    .collect::<Vec<_>>()
                    .join("; ")
            )
        };
        Evidence::new(format!("rule:{}", self.rule_id), detail, self.weight())
    }
}

/// Result of running the rule set against one event.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct RuleEvaluation {
    pub inspected_rules: usize,
    pub matches: Vec<RuleMatch>,
}

impl RuleEvaluation {
    pub fn is_empty(&self) -> bool {
        self.matches.is_empty()
    }

    pub fn strongest(&self) -> Option<&RuleMatch> {
        self.matches.first()
    }

    pub fn max_risk(&self) -> u8 {
        self.matches
            .iter()
            .map(|matched| matched.risk_score)
            .max()
            .unwrap_or(0)
    }

    pub fn highest_severity(&self) -> Option<Severity> {
        self.matches.iter().map(|matched| matched.severity).max()
    }

    /// True when any matched rule asks for a block.
    pub fn has_blocking_match(&self) -> bool {
        self.matches
            .iter()
            .any(|matched| matched.action == RuleAction::Block)
    }

    pub fn rule_ids(&self) -> Vec<String> {
        self.matches
            .iter()
            .map(|matched| matched.rule_id.clone())
            .collect()
    }

    pub fn evidence(&self) -> Vec<Evidence> {
        self.matches.iter().map(RuleMatch::evidence).collect()
    }
}

/// An in-memory, immutable-after-swap collection of rules.
#[derive(Debug, Clone, Default)]
pub struct RuleSet {
    rules: Vec<Rule>,
    index: HashMap<EventType, Vec<usize>>,
    /// Decision-replay digest, computed once per immutable rule snapshot.
    digest: OnceLock<String>,
}

impl RuleSet {
    /// Builds a rule set, validating every rule and rejecting duplicate ids.
    pub fn new(rules: Vec<Rule>) -> Result<Self, RuleError> {
        let mut seen = HashSet::new();
        for rule in &rules {
            rule.validate()?;
            if !seen.insert(rule.id.clone()) {
                return Err(RuleError::DuplicateId(rule.id.clone()));
            }
        }
        let mut set = Self {
            rules,
            index: HashMap::new(),
            digest: OnceLock::new(),
        };
        set.rebuild_index();
        Ok(set)
    }

    pub fn empty() -> Self {
        Self::default()
    }

    fn rebuild_index(&mut self) {
        self.digest = OnceLock::new();
        self.index.clear();
        for (position, rule) in self.rules.iter().enumerate() {
            for event_type in &rule.event_types {
                self.index.entry(*event_type).or_default().push(position);
            }
        }
    }

    /// Stable digest of rule ids, versions, enabled state and integrity.
    /// Cached because every persisted decision fingerprints the rule set.
    pub fn digest(&self) -> &str {
        self.digest.get_or_init(|| {
            let mut parts: Vec<String> = self
                .rules
                .iter()
                .map(|rule| {
                    let integrity = rule
                        .integrity
                        .clone()
                        .unwrap_or_else(|| rule.compute_integrity());
                    format!(
                        "{}@{}:{}:{}",
                        rule.id,
                        rule.version,
                        if rule.enabled { "on" } else { "off" },
                        integrity
                    )
                })
                .collect();
            parts.sort();
            sha256_hex(parts.join("\n").as_bytes())
        })
    }

    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn enabled_count(&self) -> usize {
        self.rules.iter().filter(|rule| rule.enabled).count()
    }

    pub fn get(&self, rule_id: &str) -> Option<&Rule> {
        self.rules.iter().find(|rule| rule.id == rule_id)
    }

    /// Registers a rule, or replaces the rule with the same id (version bump).
    pub fn upsert(&mut self, rule: Rule) -> Result<(), RuleError> {
        rule.validate()?;
        match self
            .rules
            .iter_mut()
            .find(|existing| existing.id == rule.id)
        {
            Some(existing) => *existing = rule,
            None => self.rules.push(rule),
        }
        self.rebuild_index();
        Ok(())
    }

    pub fn remove(&mut self, rule_id: &str) -> Result<Rule, RuleError> {
        let position = self
            .rules
            .iter()
            .position(|rule| rule.id == rule_id)
            .ok_or_else(|| RuleError::NotFound(rule_id.to_string()))?;
        let removed = self.rules.remove(position);
        self.rebuild_index();
        Ok(removed)
    }

    pub fn set_enabled(&mut self, rule_id: &str, enabled: bool) -> Result<(), RuleError> {
        let rule = self
            .rules
            .iter_mut()
            .find(|rule| rule.id == rule_id)
            .ok_or_else(|| RuleError::NotFound(rule_id.to_string()))?;
        rule.enabled = enabled;
        self.digest = OnceLock::new();
        Ok(())
    }

    pub fn conflicts(&self) -> Vec<RuleConflict> {
        detect_conflicts(&self.rules)
    }

    /// Enabled sequence rules that apply to one event type.
    ///
    /// The runtime feeds every event to these rules' tracker; the single-event
    /// evaluator intentionally skips them.
    pub fn sequence_candidates(&self, event_type: EventType) -> Vec<&Rule> {
        let Some(candidates) = self.index.get(&event_type) else {
            return Vec::new();
        };
        candidates
            .iter()
            .map(|position| &self.rules[*position])
            .filter(|rule| rule.enabled && rule.sequence.is_some())
            .collect()
    }

    /// Evaluates all enabled rules that apply to the event's type.
    pub fn evaluate(&self, event: &SecurityEvent) -> RuleEvaluation {
        let mut evaluation = RuleEvaluation::default();
        let Some(candidates) = self.index.get(&event.event_type) else {
            return evaluation;
        };

        // Most built-in HTTP rules inspect the synthetic `analysis` text.
        // Build it once per evaluation instead of once per condition.
        let needs_analysis = candidates.iter().any(|position| {
            let rule = &self.rules[*position];
            rule.enabled
                && rule.sequence.is_none()
                && rule
                    .conditions
                    .iter()
                    .any(|condition| condition.field == "features.analysis")
        });
        let cached_analysis = if needs_analysis {
            crate::condition::cached_analysis_value(event)
        } else {
            None
        };

        for position in candidates {
            let rule = &self.rules[*position];
            if !rule.enabled {
                continue;
            }
            // Sequence rules are evaluated by the stateful tracker, not by the
            // single-event evaluator: their steps span several events.
            if rule.sequence.is_some() {
                continue;
            }
            evaluation.inspected_rules += 1;

            // Decide the rule first without allocating trace strings for rules
            // that do not match. Traces are built only for matches.
            let matched = match rule.match_mode {
                MatchMode::All => rule.conditions.iter().all(|condition| {
                    crate::condition::condition_matches_cached(
                        condition,
                        event,
                        cached_analysis.as_ref(),
                    )
                }),
                MatchMode::Any => rule.conditions.iter().any(|condition| {
                    crate::condition::condition_matches_cached(
                        condition,
                        event,
                        cached_analysis.as_ref(),
                    )
                }),
            };
            // A rule with no conditions matches every event of its types; this
            // is allowed and documented ("catch-all" rule).
            if !matched {
                continue;
            }

            let traces = evaluate_conditions(rule, event, cached_analysis.as_ref());
            evaluation.matches.push(RuleMatch {
                rule_id: rule.id.clone(),
                rule_name: rule.name.clone(),
                version: rule.version,
                priority: rule.priority,
                risk_score: rule.risk_score,
                severity: rule.severity,
                action: rule.action,
                matched_conditions: traces.iter().filter(|trace| trace.matched).count(),
                total_conditions: traces.len(),
                traces,
            });
        }

        // Highest priority first, then strongest evidence, then stable by id.
        evaluation.matches.sort_by(|left, right| {
            right
                .priority
                .cmp(&left.priority)
                .then_with(|| right.risk_score.cmp(&left.risk_score))
                .then_with(|| left.rule_id.cmp(&right.rule_id))
        });
        evaluation
    }
}

fn evaluate_conditions(
    rule: &Rule,
    event: &SecurityEvent,
    cached_analysis: Option<&serde_json::Value>,
) -> Vec<ConditionTrace> {
    rule.conditions
        .iter()
        .map(|condition: &Condition| {
            crate::condition::evaluate_condition_cached(condition, event, cached_analysis)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Condition, ConditionOp, RuleMetadata};
    use securitai_core::{EventSource, SecurityEvent};
    use serde_json::json;

    fn rule(id: &str, conditions: Vec<Condition>, match_mode: MatchMode) -> Rule {
        Rule {
            id: id.into(),
            name: format!("Rule {id}"),
            version: 1,
            description: None,
            enabled: true,
            priority: 10,
            event_types: vec![EventType::ProcessExecution],
            match_mode,
            conditions,
            risk_score: 60,
            severity: Severity::High,
            action: RuleAction::Review,
            metadata: RuleMetadata::default(),
            integrity: None,
            sequence: None,
        }
    }

    fn event(path: &str) -> SecurityEvent {
        SecurityEvent::new(EventSource::Endpoint, EventType::ProcessExecution)
            .with_feature("path", path)
    }

    #[test]
    fn all_mode_requires_every_condition() {
        let set = RuleSet::new(vec![rule(
            "r1",
            vec![
                Condition::new("features.path", ConditionOp::StartsWith, json!("/tmp/")),
                Condition::new(
                    "event_type",
                    ConditionOp::Equals,
                    json!("process_execution"),
                ),
            ],
            MatchMode::All,
        )])
        .unwrap();
        assert!(set.evaluate(&event("/tmp/a.sh")).matches.len() == 1);
        assert!(set.evaluate(&event("/usr/bin/true")).is_empty());
    }

    #[test]
    fn any_mode_needs_one_condition() {
        let set = RuleSet::new(vec![rule(
            "r1",
            vec![
                Condition::new("features.path", ConditionOp::EndsWith, json!(".sh")),
                Condition::new("features.path", ConditionOp::EndsWith, json!(".command")),
            ],
            MatchMode::Any,
        )])
        .unwrap();
        assert_eq!(set.evaluate(&event("/tmp/a.command")).matches.len(), 1);
        assert!(set.evaluate(&event("/tmp/a.txt")).is_empty());
    }

    #[test]
    fn only_rules_for_the_event_type_are_inspected() {
        let set = RuleSet::new(vec![rule("r1", vec![], MatchMode::All)]).unwrap();
        let file_event = SecurityEvent::new(EventSource::Endpoint, EventType::FileCreated)
            .with_feature("path", "/tmp/a.txt");
        let evaluation = set.evaluate(&file_event);
        assert_eq!(evaluation.inspected_rules, 0);
        assert!(evaluation.is_empty());
    }

    #[test]
    fn disabled_rules_are_skipped() {
        let mut set = RuleSet::new(vec![rule("r1", vec![], MatchMode::All)]).unwrap();
        set.set_enabled("r1", false).unwrap();
        assert_eq!(set.evaluate(&event("/tmp/a")).inspected_rules, 0);
        assert_eq!(set.enabled_count(), 0);
    }

    #[test]
    fn matches_are_ordered_by_priority_then_risk() {
        let mut low = rule("a.low", vec![], MatchMode::All);
        low.priority = 1;
        low.risk_score = 90;
        let mut high = rule("b.high", vec![], MatchMode::All);
        high.priority = 50;
        high.risk_score = 40;
        let set = RuleSet::new(vec![low, high]).unwrap();
        let evaluation = set.evaluate(&event("/tmp/a"));
        assert_eq!(evaluation.rule_ids(), vec!["b.high", "a.low"]);
        assert_eq!(evaluation.max_risk(), 90);
    }

    #[test]
    fn upsert_replaces_and_remove_deletes() {
        let mut set = RuleSet::new(vec![rule("r1", vec![], MatchMode::All)]).unwrap();
        let mut updated = rule("r1", vec![], MatchMode::All);
        updated.version = 2;
        updated.risk_score = 99;
        set.upsert(updated).unwrap();
        assert_eq!(set.len(), 1);
        assert_eq!(set.get("r1").unwrap().risk_score, 99);
        assert_eq!(set.get("r1").unwrap().version, 2);

        set.remove("r1").unwrap();
        assert!(set.is_empty());
        assert!(matches!(set.remove("r1"), Err(RuleError::NotFound(_))));
    }

    #[test]
    fn duplicate_ids_are_rejected() {
        let duplicate = rule("r1", vec![], MatchMode::All);
        assert!(matches!(
            RuleSet::new(vec![duplicate.clone(), duplicate]),
            Err(RuleError::DuplicateId(_))
        ));
    }

    #[test]
    fn evaluation_reports_evidence() {
        let set = RuleSet::new(vec![rule(
            "r1",
            vec![Condition::new(
                "features.path",
                ConditionOp::StartsWith,
                json!("/tmp/"),
            )],
            MatchMode::All,
        )])
        .unwrap();
        let evaluation = set.evaluate(&event("/tmp/a.sh"));
        let evidence = evaluation.evidence();
        assert_eq!(evidence.len(), 1);
        assert_eq!(evidence[0].origin, "rule:r1");
        assert!(evidence[0].weight > 0.5);
        assert!(evaluation.has_blocking_match() == false);
    }
}
