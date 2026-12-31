//! Rule data model and validation.
//!
//! Validation rules exist so that a malformed or hostile rule document is
//! rejected at load time instead of silently never matching (or matching
//! everything) at analysis time.

use securitai_core::{hash, EventType, Severity};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

pub const MAX_RULE_ID_LEN: usize = 128;
pub const MAX_RULE_NAME_LEN: usize = 200;
/// Upper bound on one rule's alternatives.  The HTTP guardrail library uses
/// several dozen high-precision patterns per family; 80 keeps the evaluation
/// bounded while allowing one rule to cover a whole payload family.
pub const MAX_CONDITIONS: usize = 80;
pub const MAX_CONDITION_VALUE_BYTES: usize = 8_192;
/// Upper bound on the steps of one sequence rule.
pub const MAX_SEQUENCE_STEPS: usize = 8;
/// Upper bound on one sequence rule's correlation window (one hour).
pub const MAX_SEQUENCE_WINDOW_MS: i64 = 3_600_000;
pub const MAX_FIELD_PATH_LEN: usize = 96;

/// Root field paths a rule condition may address.
pub const ROOT_FIELDS: [&str; 6] = [
    "event_type",
    "source",
    "priority",
    "context_id",
    "subject",
    "features",
];

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RuleError {
    #[error("rule '{rule_id}' is invalid: {message}")]
    Invalid { rule_id: String, message: String },
    #[error("duplicate rule id '{0}'")]
    DuplicateId(String),
    #[error(
        "rule '{rule_id}' failed integrity verification (declared {declared}, computed {computed})"
    )]
    IntegrityMismatch {
        rule_id: String,
        declared: String,
        computed: String,
    },
    #[error("unknown rule '{0}'")]
    NotFound(String),
}

impl RuleError {
    pub fn invalid(rule_id: impl Into<String>, message: impl Into<String>) -> Self {
        RuleError::Invalid {
            rule_id: rule_id.into(),
            message: message.into(),
        }
    }
}

/// How multiple conditions of one rule combine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchMode {
    All,
    Any,
}

impl Default for MatchMode {
    fn default() -> Self {
        MatchMode::All
    }
}

/// Comparison operators available to rule authors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConditionOp {
    Equals,
    NotEquals,
    Contains,
    StartsWith,
    EndsWith,
    In,
    GreaterThan,
    GreaterOrEqual,
    LessThan,
    LessOrEqual,
    Exists,
    Missing,
}

impl ConditionOp {
    pub fn as_str(&self) -> &'static str {
        match self {
            ConditionOp::Equals => "equals",
            ConditionOp::NotEquals => "not_equals",
            ConditionOp::Contains => "contains",
            ConditionOp::StartsWith => "starts_with",
            ConditionOp::EndsWith => "ends_with",
            ConditionOp::In => "in",
            ConditionOp::GreaterThan => "greater_than",
            ConditionOp::GreaterOrEqual => "greater_or_equal",
            ConditionOp::LessThan => "less_than",
            ConditionOp::LessOrEqual => "less_or_equal",
            ConditionOp::Exists => "exists",
            ConditionOp::Missing => "missing",
        }
    }

    fn expects_number(&self) -> bool {
        matches!(
            self,
            ConditionOp::GreaterThan
                | ConditionOp::GreaterOrEqual
                | ConditionOp::LessThan
                | ConditionOp::LessOrEqual
        )
    }

    fn expects_string(&self) -> bool {
        matches!(
            self,
            ConditionOp::Contains | ConditionOp::StartsWith | ConditionOp::EndsWith
        )
    }

    fn ignores_value(&self) -> bool {
        matches!(self, ConditionOp::Exists | ConditionOp::Missing)
    }
}

/// One field comparison inside a rule.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Condition {
    pub field: String,
    pub op: ConditionOp,
    #[serde(default)]
    pub value: Value,
    /// String comparisons are case-insensitive unless this is set to `true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case_sensitive: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

impl Condition {
    pub fn new(field: impl Into<String>, op: ConditionOp, value: Value) -> Self {
        Self {
            field: field.into(),
            op,
            value,
            case_sensitive: None,
            description: None,
        }
    }
}

/// A multi-step rule: every step must match the same correlation key inside
/// one time window, in order. Steps are conditions; the first step starts the
/// sequence and each following step advances it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SequenceSpec {
    /// Total window covering every step, in milliseconds.
    pub within_ms: i64,
    pub steps: Vec<Condition>,
}

/// What the engine should do when the rule matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    /// Explicitly benign; suppresses nothing but records trust.
    Allow,
    /// Record only (low-noise signal, feeds behaviour context in Phase 5).
    Monitor,
    /// Surface for review; policy may hold the event.
    Review,
    /// Strong malicious evidence; policy may block.
    Block,
}

impl RuleAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            RuleAction::Allow => "allow",
            RuleAction::Monitor => "monitor",
            RuleAction::Review => "review",
            RuleAction::Block => "block",
        }
    }

    pub fn is_restrictive(&self) -> bool {
        matches!(self, RuleAction::Review | RuleAction::Block)
    }
}

/// Provenance of a rule document.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RuleMetadata {
    #[serde(default = "default_source")]
    pub source: String,
    #[serde(default = "default_license")]
    pub license: String,
}

fn default_source() -> String {
    "local".to_string()
}

fn default_license() -> String {
    "unspecified".to_string()
}

impl Default for RuleMetadata {
    fn default() -> Self {
        Self {
            source: default_source(),
            license: default_license(),
        }
    }
}

/// A declarative detection rule.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Rule {
    pub id: String,
    pub name: String,
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    /// Higher priority wins when several rules match the same event.
    #[serde(default)]
    pub priority: i32,
    pub event_types: Vec<EventType>,
    #[serde(default)]
    pub match_mode: MatchMode,
    #[serde(default)]
    pub conditions: Vec<Condition>,
    /// 0..=100; this is evidence strength, not a final verdict.
    pub risk_score: u8,
    #[serde(default = "default_severity")]
    pub severity: Severity,
    #[serde(default = "default_action")]
    pub action: RuleAction,
    #[serde(default)]
    pub metadata: RuleMetadata,
    /// Optional SHA-256 over the rule body (all other fields).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub integrity: Option<String>,
    /// Optional ordered, time-bounded sequence (`stateful` rule).
    ///
    /// A sequence rule carries no single-event `conditions`: it fires only
    /// when all steps match the same correlation key in order within
    /// `within_ms`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sequence: Option<SequenceSpec>,
}

fn default_version() -> u32 {
    1
}

fn default_enabled() -> bool {
    true
}

fn default_severity() -> Severity {
    Severity::Medium
}

fn default_action() -> RuleAction {
    RuleAction::Review
}

impl Rule {
    pub fn applies_to(&self, event_type: EventType) -> bool {
        self.event_types.contains(&event_type)
    }

    /// SHA-256 over the canonical serialisation of the rule body.
    pub fn compute_integrity(&self) -> String {
        let mut clone = self.clone();
        clone.integrity = None;
        let payload = serde_json::to_string(&clone).unwrap_or_default();
        hash::sha256_hex(payload.as_bytes())
    }

    pub fn verify_integrity(&self) -> Result<(), RuleError> {
        match &self.integrity {
            None => Ok(()),
            Some(declared) => {
                let computed = self.compute_integrity();
                if declared.eq_ignore_ascii_case(&computed) {
                    Ok(())
                } else {
                    Err(RuleError::IntegrityMismatch {
                        rule_id: self.id.clone(),
                        declared: declared.clone(),
                        computed,
                    })
                }
            }
        }
    }

    /// Returns a copy with the integrity digest set.
    pub fn with_integrity(mut self) -> Self {
        let digest = self.compute_integrity();
        self.integrity = Some(digest);
        self
    }

    pub fn validate(&self) -> Result<(), RuleError> {
        if self.id.is_empty() || self.id.len() > MAX_RULE_ID_LEN {
            return Err(RuleError::invalid(
                &self.id,
                format!("id must be 1..={MAX_RULE_ID_LEN} bytes"),
            ));
        }
        if !self
            .id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':'))
        {
            return Err(RuleError::invalid(
                &self.id,
                "id may only contain ASCII alphanumerics, '.', '_', '-' and ':'",
            ));
        }
        if self.name.trim().is_empty() || self.name.len() > MAX_RULE_NAME_LEN {
            return Err(RuleError::invalid(
                &self.id,
                format!("name must be 1..={MAX_RULE_NAME_LEN} bytes"),
            ));
        }
        if self.version == 0 {
            return Err(RuleError::invalid(&self.id, "version must be >= 1"));
        }
        if self.event_types.is_empty() {
            return Err(RuleError::invalid(
                &self.id,
                "event_types must not be empty",
            ));
        }
        if self.event_types.len() > EventType::ALL.len() {
            return Err(RuleError::invalid(
                &self.id,
                "event_types contains more entries than event types exist",
            ));
        }
        let mut seen = std::collections::HashSet::new();
        for event_type in &self.event_types {
            if !seen.insert(*event_type) {
                return Err(RuleError::invalid(
                    &self.id,
                    format!("event_types lists {event_type} twice"),
                ));
            }
        }
        if self.risk_score > 100 {
            return Err(RuleError::invalid(&self.id, "risk_score must be 0..=100"));
        }
        if self.conditions.len() > MAX_CONDITIONS {
            return Err(RuleError::invalid(
                &self.id,
                format!("at most {MAX_CONDITIONS} conditions are allowed"),
            ));
        }
        if self.match_mode == MatchMode::Any && self.conditions.is_empty() {
            return Err(RuleError::invalid(
                &self.id,
                "match_mode 'any' requires at least one condition",
            ));
        }
        for (index, condition) in self.conditions.iter().enumerate() {
            validate_condition(&self.id, index, condition)?;
        }
        if let Some(sequence) = &self.sequence {
            if !self.conditions.is_empty() {
                return Err(RuleError::invalid(
                    &self.id,
                    "a sequence rule must not also carry single-event conditions",
                ));
            }
            if !(1..=MAX_SEQUENCE_WINDOW_MS).contains(&sequence.within_ms) {
                return Err(RuleError::invalid(
                    &self.id,
                    format!("sequence.within_ms must be 1..={MAX_SEQUENCE_WINDOW_MS}"),
                ));
            }
            if sequence.steps.len() < 2 || sequence.steps.len() > MAX_SEQUENCE_STEPS {
                return Err(RuleError::invalid(
                    &self.id,
                    format!("sequence.steps must have 2..={MAX_SEQUENCE_STEPS} entries"),
                ));
            }
            for (index, condition) in sequence.steps.iter().enumerate() {
                validate_condition(&self.id, index, condition).map_err(|error| {
                    RuleError::invalid(&self.id, format!("sequence step {index}: {error}"))
                })?;
            }
        }
        if let Some(integrity) = &self.integrity {
            if integrity.len() != 64 || !integrity.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(RuleError::invalid(
                    &self.id,
                    "integrity must be a 64 character SHA-256 hex digest",
                ));
            }
        }
        if self.metadata.source.trim().is_empty() {
            return Err(RuleError::invalid(
                &self.id,
                "metadata.source must not be empty",
            ));
        }
        if self.metadata.license.trim().is_empty() {
            return Err(RuleError::invalid(
                &self.id,
                "metadata.license must not be empty",
            ));
        }
        Ok(())
    }
}

fn validate_condition(rule_id: &str, index: usize, condition: &Condition) -> Result<(), RuleError> {
    validate_field_path(&condition.field).map_err(|message| {
        RuleError::invalid(rule_id, format!("conditions[{index}].field {message}"))
    })?;

    let value_size = serde_json::to_string(&condition.value)
        .map(|text| text.len())
        .unwrap_or(usize::MAX);
    if value_size > MAX_CONDITION_VALUE_BYTES {
        return Err(RuleError::invalid(
            rule_id,
            format!("conditions[{index}].value exceeds {MAX_CONDITION_VALUE_BYTES} bytes"),
        ));
    }

    if condition.op.expects_number() && !is_number(&condition.value) {
        return Err(RuleError::invalid(
            rule_id,
            format!(
                "conditions[{index}] uses {} but the value is not a number",
                condition.op.as_str()
            ),
        ));
    }
    if condition.op.expects_string() && !condition.value.is_string() {
        return Err(RuleError::invalid(
            rule_id,
            format!(
                "conditions[{index}] uses {} but the value is not a string",
                condition.op.as_str()
            ),
        ));
    }
    if condition.op == ConditionOp::In && !condition.value.is_array() {
        return Err(RuleError::invalid(
            rule_id,
            format!("conditions[{index}] uses 'in' but the value is not an array"),
        ));
    }
    if condition.op.ignores_value() && !condition.value.is_null() {
        return Err(RuleError::invalid(
            rule_id,
            format!(
                "conditions[{index}] uses '{}' which takes no value",
                condition.op.as_str()
            ),
        ));
    }
    if let Some(description) = &condition.description {
        if description.len() > 512 {
            return Err(RuleError::invalid(
                rule_id,
                format!("conditions[{index}].description exceeds 512 bytes"),
            ));
        }
    }
    Ok(())
}

fn is_number(value: &Value) -> bool {
    value.is_number()
        || value
            .as_str()
            .map(|text| text.parse::<f64>().is_ok())
            .unwrap_or(false)
}

/// Validates a rule field path such as `features.path` or `subject.process_id`.
pub fn validate_field_path(path: &str) -> Result<(), String> {
    if path.is_empty() || path.len() > MAX_FIELD_PATH_LEN {
        return Err(format!("must be 1..={MAX_FIELD_PATH_LEN} bytes"));
    }
    let segments: Vec<&str> = path.split('.').collect();
    if segments.len() > 3 {
        return Err("may have at most 3 segments".to_string());
    }
    if !ROOT_FIELDS.contains(&segments[0]) {
        return Err(format!("must start with one of {}", ROOT_FIELDS.join(", ")));
    }
    if matches!(segments[0], "subject" | "features") && segments.len() < 2 {
        return Err(format!("'{}' requires a sub-field", segments[0]));
    }
    if !matches!(segments[0], "subject" | "features") && segments.len() > 1 {
        return Err(format!("'{}' is a scalar field", segments[0]));
    }
    for segment in &segments {
        if segment.is_empty() {
            return Err("must not contain empty segments".to_string());
        }
        if !segment
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
        {
            return Err(format!("segment '{segment}' has invalid characters"));
        }
        if segment.starts_with("__") {
            // Reserved for engine internals; also blocks prototype-pollution
            // style payloads from being smuggled into rule documents.
            return Err(format!("segment '{segment}' uses a reserved prefix"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn rule() -> Rule {
        Rule {
            id: "test.rule".into(),
            name: "Test rule".into(),
            version: 1,
            description: None,
            enabled: true,
            priority: 10,
            event_types: vec![EventType::FileCreated],
            match_mode: MatchMode::All,
            conditions: vec![Condition::new(
                "features.path",
                ConditionOp::StartsWith,
                json!("/tmp/"),
            )],
            risk_score: 50,
            severity: Severity::Medium,
            action: RuleAction::Review,
            metadata: RuleMetadata::default(),
            integrity: None,
            sequence: None,
        }
    }

    #[test]
    fn valid_rule_passes() {
        rule().validate().unwrap();
    }

    #[test]
    fn rejects_bad_ids() {
        let mut bad = rule();
        bad.id = "has space".into();
        assert!(bad.validate().is_err());
        bad.id = String::new();
        assert!(bad.validate().is_err());
    }

    #[test]
    fn rejects_unknown_field_roots() {
        let mut bad = rule();
        bad.conditions[0].field = "featuresx.path".into();
        let error = bad.validate().unwrap_err();
        assert!(error.to_string().contains("must start with"), "{error}");
    }

    #[test]
    fn rejects_operator_value_mismatch() {
        let mut bad = rule();
        bad.conditions[0] = Condition::new("features.path", ConditionOp::GreaterThan, json!("x"));
        assert!(bad.validate().is_err());
        bad.conditions[0] = Condition::new("features.path", ConditionOp::In, json!("x"));
        assert!(bad.validate().is_err());
    }

    #[test]
    fn rejects_duplicate_event_types() {
        let mut bad = rule();
        bad.event_types = vec![EventType::FileCreated, EventType::FileCreated];
        assert!(bad.validate().is_err());
    }

    #[test]
    fn integrity_digest_is_stable_and_detects_tampering() {
        let signed = rule().with_integrity();
        assert!(signed.verify_integrity().is_ok());
        let mut tampered = signed.clone();
        tampered.risk_score = 99;
        assert!(matches!(
            tampered.verify_integrity(),
            Err(RuleError::IntegrityMismatch { .. })
        ));
    }

    #[test]
    fn rejects_malformed_integrity_digest() {
        let mut bad = rule();
        bad.integrity = Some("not-a-digest".into());
        assert!(bad.validate().is_err());
    }

    #[test]
    fn condition_count_limit_is_bounded() {
        let mut sized = rule();
        sized.match_mode = MatchMode::Any;
        sized.conditions = (0..MAX_CONDITIONS)
            .map(|_| Condition::new("features.path", ConditionOp::Exists, json!(null)))
            .collect();
        sized.validate().unwrap();
        sized.conditions.push(Condition::new(
            "features.path",
            ConditionOp::Exists,
            json!(null),
        ));
        let error = sized.validate().unwrap_err();
        assert!(error.to_string().contains("at most 80"), "{error}");
    }
}
