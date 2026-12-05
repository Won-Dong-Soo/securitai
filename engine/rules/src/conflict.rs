//! Static rule conflict detection.
//!
//! Two rules conflict when they can both fire for the same event, sit at the
//! same priority and demand contradictory outcomes (one allows, one blocks).
//! This is a *static* check over rule metadata: it looks at event-type overlap,
//! not at whether the conditions can actually overlap, so it is a prompt for a
//! human review rather than a proof.

use crate::model::{Rule, RuleAction};
use securitai_core::EventType;
use serde::Serialize;
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuleConflict {
    pub left_rule: String,
    pub right_rule: String,
    pub shared_event_types: Vec<EventType>,
    pub reason: String,
}

/// Returns every detected conflict pair, sorted for stable output.
pub fn detect_conflicts(rules: &[Rule]) -> Vec<RuleConflict> {
    let mut conflicts = Vec::new();
    for (index, left) in rules.iter().enumerate() {
        for right in rules.iter().skip(index + 1) {
            if !left.enabled || !right.enabled {
                continue;
            }
            let shared: BTreeSet<EventType> = left
                .event_types
                .iter()
                .filter(|event_type| right.event_types.contains(event_type))
                .copied()
                .collect();
            if shared.is_empty() {
                continue;
            }
            if left.priority != right.priority {
                continue;
            }
            let reason = match (left.action, right.action) {
                (RuleAction::Allow, RuleAction::Block) | (RuleAction::Block, RuleAction::Allow) => {
                    Some("one rule allows and the other blocks at the same priority")
                }
                (RuleAction::Monitor, RuleAction::Block)
                | (RuleAction::Block, RuleAction::Monitor) => {
                    Some("one rule monitors and the other blocks at the same priority")
                }
                _ => None,
            };
            if let Some(reason) = reason {
                let (left_rule, right_rule) = if left.id <= right.id {
                    (left.id.clone(), right.id.clone())
                } else {
                    (right.id.clone(), left.id.clone())
                };
                conflicts.push(RuleConflict {
                    left_rule,
                    right_rule,
                    shared_event_types: shared.into_iter().collect(),
                    reason: reason.to_string(),
                });
            }
        }
    }
    conflicts.sort_by(|a, b| {
        a.left_rule
            .cmp(&b.left_rule)
            .then_with(|| a.right_rule.cmp(&b.right_rule))
    });
    conflicts
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{MatchMode, RuleMetadata};
    use securitai_core::{EventType, Severity};

    fn rule(id: &str, action: RuleAction, priority: i32, event_types: Vec<EventType>) -> Rule {
        Rule {
            id: id.into(),
            name: id.into(),
            version: 1,
            description: None,
            enabled: true,
            priority,
            event_types,
            match_mode: MatchMode::All,
            conditions: vec![],
            risk_score: 50,
            severity: Severity::Medium,
            action,
            metadata: RuleMetadata::default(),
            integrity: None,
            sequence: None,
        }
    }

    #[test]
    fn detects_contradictory_actions_at_equal_priority() {
        let rules = vec![
            rule("a", RuleAction::Allow, 10, vec![EventType::FileCreated]),
            rule("b", RuleAction::Block, 10, vec![EventType::FileCreated]),
        ];
        let conflicts = detect_conflicts(&rules);
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].left_rule, "a");
        assert_eq!(conflicts[0].right_rule, "b");
        assert_eq!(
            conflicts[0].shared_event_types,
            vec![EventType::FileCreated]
        );
    }

    #[test]
    fn ignores_different_priorities_and_disjoint_events() {
        let rules = vec![
            rule("a", RuleAction::Allow, 10, vec![EventType::FileCreated]),
            rule("b", RuleAction::Block, 20, vec![EventType::FileCreated]),
            rule("c", RuleAction::Block, 10, vec![EventType::DnsQuery]),
        ];
        assert!(detect_conflicts(&rules).is_empty());
    }

    #[test]
    fn ignores_disabled_rules() {
        let mut disabled = rule("b", RuleAction::Block, 10, vec![EventType::FileCreated]);
        disabled.enabled = false;
        let rules = vec![
            rule("a", RuleAction::Allow, 10, vec![EventType::FileCreated]),
            disabled,
        ];
        assert!(detect_conflicts(&rules).is_empty());
    }

    #[test]
    fn builtin_rule_library_has_no_conflicts() {
        let rules = crate::loader::default_rules().unwrap();
        assert!(detect_conflicts(&rules).is_empty());
    }
}
