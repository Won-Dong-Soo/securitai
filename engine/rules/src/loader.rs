//! Rule document loading, integrity verification and the built-in library.

use crate::model::Rule;
use serde::Deserialize;
use thiserror::Error;

#[derive(Debug, Clone, Error)]
pub enum RuleLoadError {
    #[error("rule document is not valid JSON: {0}")]
    Json(String),
    #[error("rule document must be a JSON array of rules or an object with a 'rules' array")]
    Shape,
    #[error("rule #{index} failed validation: {message}")]
    Invalid { index: usize, message: String },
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
    validate_document(&rules)?;
    Ok(rules)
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
}
