//! Rule document loading, integrity verification and the built-in library.

use crate::model::{MatchMode, Rule, RuleError, MAX_CONDITIONS};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use thiserror::Error;

#[derive(Debug, Clone, Error)]
pub enum RuleLoadError {
    #[error("rule document is not valid JSON: {0}")]
    Json(String),
    #[error("rule document must be a JSON array of rules or an object with a 'rules' array")]
    Shape,
    #[error("rule #{index} failed validation: {message}")]
    Invalid { index: usize, message: String },
    #[error("rule normalization failed: {0}")]
    Normalization(String),
    #[error("duplicate rule id '{0}' in document")]
    DuplicateId(String),
}

#[derive(Deserialize)]
struct RuleDocument {
    rules: Vec<Rule>,
}

/// Parses and validates a rule document.
///
/// Accepts either a bare array of rules or `{ "rules": [ ... ] }`, which is the
/// shape used by signed rule packs.
pub fn load_rules(text: &str) -> Result<Vec<Rule>, RuleLoadError> {
    let value: serde_json::Value =
        serde_json::from_str(text).map_err(|error| RuleLoadError::Json(error.to_string()))?;
    let rules: Vec<Rule> = match value {
        serde_json::Value::Array(_) => {
            serde_json::from_value(value).map_err(|error| RuleLoadError::Json(error.to_string()))?
        }
        serde_json::Value::Object(_) => {
            let document: RuleDocument = serde_json::from_value(value)
                .map_err(|error| RuleLoadError::Json(error.to_string()))?;
            document.rules
        }
        _ => return Err(RuleLoadError::Shape),
    };
    let rules = normalize_rules(rules)?;
    validate_document(&rules)?;
    Ok(rules)
}

/// Validates an already-parsed rule list (ids, per-rule constraints, integrity).
pub fn validate_document(rules: &[Rule]) -> Result<(), RuleLoadError> {
    let mut seen = std::collections::HashSet::new();
    for (index, rule) in rules.iter().enumerate() {
        rule.validate().map_err(|error| RuleLoadError::Invalid {
            index,
            message: error.to_string(),
        })?;
        rule.verify_integrity()
            .map_err(|error| RuleLoadError::Invalid {
                index,
                message: error.to_string(),
            })?;
        if !seen.insert(rule.id.clone()) {
            return Err(RuleLoadError::DuplicateId(rule.id.clone()));
        }
    }
    Ok(())
}

/// Loads an already-deserialised slice of rules.
pub fn load_rules_from_slice(rules: Vec<Rule>) -> Result<Vec<Rule>, RuleLoadError> {
    let rules = normalize_rules(rules)?;
    validate_document(&rules)?;
    Ok(rules)
}

/// Splits oversized `Any` rules into bounded rules without dropping conditions.
///
/// A split is safe only for `Any`: each partition remains an independent OR
/// branch. Oversized `All` rules fail rather than changing their semantics.
pub fn split_oversized_any_rules(rules: Vec<Rule>) -> Result<Vec<Rule>, RuleError> {
    normalize_oversized_any_rules(rules, false)
}

/// Recovers a partially persisted split, accepting only exact, integrity-valid
/// partitions generated from the same oversized source rule.
pub fn recover_oversized_any_rule_partitions(rules: Vec<Rule>) -> Result<Vec<Rule>, RuleError> {
    normalize_oversized_any_rules(rules, true)
}

fn normalize_oversized_any_rules(
    rules: Vec<Rule>,
    recover_existing_parts: bool,
) -> Result<Vec<Rule>, RuleError> {
    let mut existing = HashMap::with_capacity(rules.len());
    for rule in &rules {
        if existing.insert(rule.id.as_str(), rule).is_some() {
            return Err(RuleError::DuplicateId(rule.id.clone()));
        }
    }

    let mut recovered_parts = HashSet::new();
    for rule in rules
        .iter()
        .filter(|rule| rule.conditions.len() > MAX_CONDITIONS)
    {
        if rule.match_mode != MatchMode::Any {
            return Err(RuleError::invalid(
                &rule.id,
                "oversized non-Any rule cannot be split without changing its match semantics",
            ));
        }
        rule.verify_integrity()?;
        let chunks: Vec<_> = rule.conditions.chunks(MAX_CONDITIONS).collect();
        for (index, conditions) in chunks.iter().enumerate().skip(1) {
            let candidate = split_rule_part(rule, index, conditions);
            if let Some(previous) = existing.get(candidate.id.as_str()) {
                if !recover_existing_parts {
                    return Err(RuleError::invalid(
                        &rule.id,
                        format!(
                            "cannot split oversized rule because '{}' is already in use",
                            candidate.id
                        ),
                    ));
                }
                previous.verify_integrity()?;
                let mut previous = (**previous).clone();
                previous.integrity = None;
                if previous != candidate {
                    return Err(RuleError::invalid(
                        &rule.id,
                        format!(
                            "cannot split oversized rule because '{}' is already in use",
                            candidate.id
                        ),
                    ));
                }
                recovered_parts.insert(candidate.id);
            }
        }
    }

    drop(existing);
    let mut normalized = Vec::with_capacity(rules.len() + recovered_parts.len());
    for rule in rules {
        if recovered_parts.contains(&rule.id) {
            continue;
        }
        if rule.conditions.len() <= MAX_CONDITIONS {
            normalized.push(rule);
            continue;
        }

        rule.verify_integrity()?;
        let chunks: Vec<_> = rule.conditions.chunks(MAX_CONDITIONS).collect();
        for (index, conditions) in chunks.iter().enumerate() {
            let part = if index == 0 {
                let mut base = rule.clone();
                base.version = rule.version.saturating_add(1);
                base.conditions = conditions.to_vec();
                base.integrity = None;
                base
            } else {
                split_rule_part(&rule, index, conditions)
            };
            part.validate()?;
            normalized.push(part);
        }
    }
    Ok(normalized)
}

fn split_rule_part(rule: &Rule, index: usize, conditions: &[crate::model::Condition]) -> Rule {
    let part_number = index + 1;
    let mut part = rule.clone();
    part.id = format!("{}.part-{part_number}", rule.id);
    part.name = format!("{} (part {part_number})", rule.name);
    part.version = rule.version.saturating_add(1);
    part.conditions = conditions.to_vec();
    part.integrity = None;
    part
}

fn normalize_rules(rules: Vec<Rule>) -> Result<Vec<Rule>, RuleLoadError> {
    split_oversized_any_rules(rules).map_err(|error| match error {
        RuleError::DuplicateId(id) => RuleLoadError::DuplicateId(id),
        other => RuleLoadError::Normalization(other.to_string()),
    })
}

/// The built-in Free-tier rule library.
pub fn default_rules() -> Result<Vec<Rule>, RuleLoadError> {
    load_rules(crate::DEFAULT_RULES_JSON)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_library_loads_and_is_ordered() {
        let rules = default_rules().unwrap();
        assert!(rules.len() >= 10, "expected a useful builtin library");
        for rule in &rules {
            assert!(rule.enabled, "{} should be enabled", rule.id);
            assert!(rule.risk_score > 0, "{} should carry risk", rule.id);
            assert!(
                rule.conditions.len() <= MAX_CONDITIONS,
                "{} exceeded the per-rule condition limit",
                rule.id
            );
        }
        let ids: std::collections::HashSet<_> = rules.iter().map(|rule| &rule.id).collect();
        assert_eq!(ids.len(), rules.len());
    }

    #[test]
    fn accepts_object_document_shape() {
        let text = r#"{"rules":[{"id":"x.y","name":"X","event_types":["dns_query"],
            "conditions":[{"field":"features.query","op":"exists"}],"risk_score":10}]}"#;
        let rules = load_rules(text).unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].id, "x.y");
    }

    #[test]
    fn rejects_duplicate_ids() {
        let text = r#"[
            {"id":"dup","name":"A","event_types":["dns_query"],"risk_score":10},
            {"id":"dup","name":"B","event_types":["dns_query"],"risk_score":10}
        ]"#;
        assert!(matches!(
            load_rules(text),
            Err(RuleLoadError::DuplicateId(_))
        ));
    }

    #[test]
    fn rejects_wrong_document_shape() {
        assert!(matches!(load_rules("\"nope\""), Err(RuleLoadError::Shape)));
        assert!(matches!(load_rules("{"), Err(RuleLoadError::Json(_))));
    }

    #[test]
    fn rejects_rules_with_unknown_operator() {
        let text = r#"[{"id":"x.y","name":"X","event_types":["dns_query"],
            "conditions":[{"field":"features.query","op":"evaluate_javascript"}],
            "risk_score":10}]"#;
        assert!(matches!(load_rules(text), Err(RuleLoadError::Json(_))));
    }

    #[test]
    fn rejects_tampered_signed_rule() {
        let rules = default_rules().unwrap();
        let signed = rules[0].clone().with_integrity();
        let text = serde_json::to_string(&vec![signed]).unwrap();
        assert!(load_rules(&text).is_ok());

        let mut tampered_rule = rules[0].clone().with_integrity();
        tampered_rule.risk_score = 10;
        let tampered = serde_json::to_string(&vec![tampered_rule]).unwrap();
        assert!(matches!(
            load_rules(&tampered),
            Err(RuleLoadError::Invalid { .. })
        ));
    }

    #[test]
    fn splits_oversized_any_rule_before_validation_and_preserves_every_condition() {
        let mut rule = default_rules()
            .unwrap()
            .into_iter()
            .find(|rule| rule.id == "sec.http.command-injection")
            .unwrap();
        for index in 0..(MAX_CONDITIONS + 3) {
            rule.conditions.push(crate::Condition::new(
                "features.query",
                crate::ConditionOp::Contains,
                serde_json::Value::String(format!("loader-marker-{index}")),
            ));
        }
        let expected = rule.conditions.clone();
        let text = serde_json::to_string(&[rule]).unwrap();

        let rules = load_rules(&text).unwrap();
        assert_eq!(rules.len(), 2);
        assert!(rules
            .iter()
            .all(|rule| rule.conditions.len() <= MAX_CONDITIONS));
        let conditions: Vec<_> = rules
            .iter()
            .flat_map(|rule| rule.conditions.iter().cloned())
            .collect();
        assert_eq!(conditions, expected);
        assert_eq!(rules[1].id, "sec.http.command-injection.part-2");
        assert_eq!(rules[1].action, rules[0].action);
        assert_eq!(rules[1].priority, rules[0].priority);
        assert_eq!(rules[1].metadata, rules[0].metadata);
    }

    #[test]
    fn rejects_oversized_all_rule_without_changing_its_semantics() {
        let mut rule = default_rules().unwrap().remove(0);
        rule.match_mode = MatchMode::All;
        rule.conditions.resize_with(MAX_CONDITIONS + 1, || {
            crate::Condition::new(
                "features.query",
                crate::ConditionOp::Contains,
                serde_json::Value::String("all-marker".to_string()),
            )
        });

        assert!(matches!(
            load_rules_from_slice(vec![rule]),
            Err(RuleLoadError::Normalization(message))
                if message.contains("non-Any rule cannot be split")
        ));
    }

    #[test]
    fn recovers_an_already_written_partition() {
        let mut rule = default_rules()
            .unwrap()
            .into_iter()
            .find(|rule| rule.id == "sec.http.command-injection")
            .unwrap();
        rule.conditions.resize_with(MAX_CONDITIONS + 2, || {
            crate::Condition::new(
                "features.query",
                crate::ConditionOp::Contains,
                serde_json::Value::String("recovery-marker".to_string()),
            )
        });
        let expected_part = split_rule_part(&rule, 1, &rule.conditions[MAX_CONDITIONS..]);
        let normalized =
            recover_oversized_any_rule_partitions(vec![expected_part.clone(), rule.clone()])
                .unwrap();

        assert_eq!(normalized.len(), 2);
        assert!(normalized.iter().any(|entry| entry.id == rule.id));
        assert!(normalized.iter().any(|entry| entry == &expected_part));
    }

    #[test]
    fn rejects_partition_id_collision_with_different_rule() {
        let mut rule = default_rules()
            .unwrap()
            .into_iter()
            .find(|rule| rule.id == "sec.http.command-injection")
            .unwrap();
        rule.conditions.resize_with(MAX_CONDITIONS + 1, || {
            crate::Condition::new(
                "features.query",
                crate::ConditionOp::Contains,
                serde_json::Value::String("collision-marker".to_string()),
            )
        });
        let mut collision = rule.clone();
        collision.id = "sec.http.command-injection.part-2".to_string();
        collision.name = "Unrelated rule".to_string();
        collision.conditions.truncate(1);

        assert!(split_oversized_any_rules(vec![rule, collision]).is_err());
    }

    #[test]
    fn rejects_exact_partition_collision_in_rule_documents() {
        let mut rule = default_rules()
            .unwrap()
            .into_iter()
            .find(|rule| rule.id == "sec.http.command-injection")
            .unwrap();
        rule.conditions.resize_with(MAX_CONDITIONS + 1, || {
            crate::Condition::new(
                "features.query",
                crate::ConditionOp::Contains,
                serde_json::Value::String("exact-collision-marker".to_string()),
            )
        });
        let part = split_rule_part(&rule, 1, &rule.conditions[MAX_CONDITIONS..]);
        let text = serde_json::to_string(&[rule, part]).unwrap();

        assert!(matches!(
            load_rules(&text),
            Err(RuleLoadError::Normalization(message))
                if message.contains("already in use")
        ));
    }
}
