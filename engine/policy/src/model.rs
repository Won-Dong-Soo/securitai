//! Policy data model.

use crate::decision::PolicyDecision;
use securitai_core::EventType;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PolicyError {
    #[error("policy '{policy_id}' is invalid: {message}")]
    Invalid { policy_id: String, message: String },
}

impl PolicyError {
    fn invalid(policy_id: &str, message: impl Into<String>) -> Self {
        PolicyError::Invalid {
            policy_id: policy_id.to_string(),
            message: message.into(),
        }
    }
}

/// Score boundaries used to map a risk score to a decision.
///
/// ```text
/// risk <= allow_max                     -> allow
/// allow_max <  risk <= log_max          -> allow_and_log
/// log_max   <  risk <= hold_max         -> hold
/// risk > hold_max                       -> block (if confidence is sufficient)
/// ```
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicyThresholds {
    #[serde(default = "default_allow_max")]
    pub allow_max: f32,
    #[serde(default = "default_log_max")]
    pub log_max: f32,
    #[serde(default = "default_hold_max")]
    pub hold_max: f32,
    #[serde(default = "default_min_confidence_allow")]
    pub min_confidence_allow: f32,
    #[serde(default = "default_min_confidence_block")]
    pub min_confidence_block: f32,
}

fn default_allow_max() -> f32 {
    15.0
}

fn default_log_max() -> f32 {
    45.0
}

fn default_hold_max() -> f32 {
    80.0
}

fn default_min_confidence_allow() -> f32 {
    0.50
}

fn default_min_confidence_block() -> f32 {
    0.60
}

impl Default for PolicyThresholds {
    fn default() -> Self {
        Self {
            allow_max: default_allow_max(),
            log_max: default_log_max(),
            hold_max: default_hold_max(),
            min_confidence_allow: default_min_confidence_allow(),
            min_confidence_block: default_min_confidence_block(),
        }
    }
}

impl PolicyThresholds {
    pub fn validate(&self) -> Result<(), PolicyError> {
        for (name, value) in [
            ("allow_max", self.allow_max),
            ("log_max", self.log_max),
            ("hold_max", self.hold_max),
        ] {
            if !(0.0..=100.0).contains(&value) {
                return Err(PolicyError::invalid(
                    "thresholds",
                    format!("{name} must be within 0..=100"),
                ));
            }
        }
        if !(self.allow_max <= self.log_max && self.log_max <= self.hold_max) {
            return Err(PolicyError::invalid(
                "thresholds",
                "thresholds must be monotonic: allow_max <= log_max <= hold_max",
            ));
        }
        for (name, value) in [
            ("min_confidence_allow", self.min_confidence_allow),
            ("min_confidence_block", self.min_confidence_block),
        ] {
            if !(0.0..=1.0).contains(&value) {
                return Err(PolicyError::invalid(
                    "thresholds",
                    format!("{name} must be within 0..=1"),
                ));
            }
        }
        Ok(())
    }
}

/// Per-event-type policy behaviour.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EventTypePolicy {
    pub event_type: EventType,
    /// Decision used when analysis could not be completed for this event type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_analysis_failure: Option<PolicyDecision>,
    /// Ceiling for this event type (Premium advanced policies only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_decision: Option<PolicyDecision>,
}

impl EventTypePolicy {
    pub fn failure(event_type: EventType, decision: PolicyDecision) -> Self {
        Self {
            event_type,
            on_analysis_failure: Some(decision),
            max_decision: None,
        }
    }
}

/// Explicit opt-in block gate.
///
/// By default every model, context, canary, circuit, source-flow and imported
/// signal contribution stays in the hold band. When this gate is enabled by an
/// approved policy update, a `hold` decision can be promoted to `block` only
/// when at least `min_evidence` independent evidence classes are present,
/// at least one of them is a deterministic anchor (rule, complete 4-stage
/// behaviour chain or source canary), risk/confidence reach the configured
/// floors and no earlier policy ceiling caps the event below `block`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BlockGatePolicy {
    #[serde(default)]
    pub enabled: bool,
    /// Independent evidence classes required (2..=6).
    #[serde(default = "default_block_gate_min_evidence")]
    pub min_evidence: u8,
    /// Minimum aggregate risk score required for promotion (0..=100).
    #[serde(default = "default_block_gate_min_risk")]
    pub min_risk: f32,
    /// Minimum aggregate confidence required for promotion (0..=1).
    #[serde(default = "default_block_gate_min_confidence")]
    pub min_confidence: f32,
}

fn default_block_gate_min_evidence() -> u8 {
    2
}

fn default_block_gate_min_risk() -> f32 {
    60.0
}

fn default_block_gate_min_confidence() -> f32 {
    0.70
}

impl Default for BlockGatePolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            min_evidence: default_block_gate_min_evidence(),
            min_risk: default_block_gate_min_risk(),
            min_confidence: default_block_gate_min_confidence(),
        }
    }
}

impl BlockGatePolicy {
    pub fn validate(&self) -> Result<(), PolicyError> {
        if !(2..=6).contains(&self.min_evidence) {
            return Err(PolicyError::invalid(
                "block_gate",
                "min_evidence must be within 2..=6 (a single signal never blocks)",
            ));
        }
        if !(0.0..=100.0).contains(&self.min_risk) || !self.min_risk.is_finite() {
            return Err(PolicyError::invalid(
                "block_gate",
                "min_risk must be within 0..=100",
            ));
        }
        if !(0.0..=1.0).contains(&self.min_confidence) || !self.min_confidence.is_finite() {
            return Err(PolicyError::invalid(
                "block_gate",
                "min_confidence must be within 0..=1",
            ));
        }
        Ok(())
    }
}

/// Premium-only policy adjustments.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AdvancedPolicy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thresholds: Option<PolicyThresholds>,
    /// Advanced overrides, including relaxation caps.
    #[serde(default)]
    pub overrides: Vec<EventTypePolicy>,
}

/// Per-direction web policy.
///
/// A request that was allowed does not make its response trustworthy, so the
/// two directions get independent failure and ceiling rules. The gateway's
/// observe/enforce switch is separate: this type decides what the *decision* is,
/// not whether it is applied to the socket.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DirectionPolicy {
    /// Decision used when analysis of this direction could not complete.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_analysis_failure: Option<PolicyDecision>,
    /// Ceiling this direction may reach.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_decision: Option<PolicyDecision>,
}

impl DirectionPolicy {
    pub fn with_failure(decision: PolicyDecision) -> Self {
        Self {
            on_analysis_failure: Some(decision),
            max_decision: None,
        }
    }

    pub const fn empty() -> Self {
        Self {
            on_analysis_failure: None,
            max_decision: None,
        }
    }
}

impl Default for DirectionPolicy {
    fn default() -> Self {
        Self::empty()
    }
}

/// Web-direction policy bundle.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct HttpPolicy {
    #[serde(default)]
    pub request: DirectionPolicy,
    #[serde(default)]
    pub response: DirectionPolicy,
}

impl HttpPolicy {
    /// Request analysis failure is held; response failure fails open.
    pub fn balanced() -> Self {
        Self {
            request: DirectionPolicy::with_failure(PolicyDecision::Hold),
            response: DirectionPolicy::with_failure(PolicyDecision::AllowAndLog),
        }
    }
}

/// A complete policy document.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Policy {
    pub id: String,
    pub name: String,
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub thresholds: PolicyThresholds,
    /// Free-tier fallbacks used when analysis fails.
    #[serde(default)]
    pub analysis_failure: Vec<EventTypePolicy>,
    /// Direction-specific web policy.
    #[serde(default = "default_http_policy")]
    pub http: HttpPolicy,
    /// Premium adjustments; ignored unless the entitlement allows them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advanced: Option<AdvancedPolicy>,
    /// Explicit opt-in gate that can promote a corroborated `hold` to `block`.
    /// Absent or disabled by default, so every existing install keeps the
    /// hold-only behaviour until an approved policy update turns it on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_gate: Option<BlockGatePolicy>,
}

fn default_http_policy() -> HttpPolicy {
    HttpPolicy::balanced()
}

fn default_version() -> u32 {
    1
}

impl Default for Policy {
    fn default() -> Self {
        Self::free_default()
    }
}

impl Policy {
    /// The policy every Free installation runs without any configuration.
    pub fn free_default() -> Self {
        use PolicyDecision::*;
        Self {
            id: "free-default".to_string(),
            name: "Free default policy".to_string(),
            version: 1,
            thresholds: PolicyThresholds::default(),
            http: HttpPolicy::balanced(),
            analysis_failure: vec![
                EventTypePolicy::failure(EventType::FileCreated, AllowAndLog),
                EventTypePolicy::failure(EventType::FileModified, AllowAndLog),
                EventTypePolicy::failure(EventType::FileDeleted, AllowAndLog),
                EventTypePolicy::failure(EventType::ProcessExecution, Hold),
                EventTypePolicy::failure(EventType::ProcessCreated, Hold),
                EventTypePolicy::failure(EventType::ProcessExited, Allow),
                EventTypePolicy::failure(EventType::HttpRequest, Hold),
                EventTypePolicy::failure(EventType::ApiRequest, Hold),
                // Responses fail open: a broken analyser must not stop a
                // response the client already asked for. The recorded
                // `analysis_failure` flag keeps this visible.
                EventTypePolicy::failure(EventType::HttpResponse, AllowAndLog),
                EventTypePolicy::failure(EventType::NetworkConnection, Hold),
                EventTypePolicy::failure(EventType::DnsQuery, AllowAndLog),
                EventTypePolicy::failure(EventType::SystemBehavior, AllowAndLog),
            ],
            advanced: None,
            block_gate: None,
        }
    }

    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.id.trim().is_empty() || self.id.len() > 128 {
            return Err(PolicyError::invalid(&self.id, "id must be 1..=128 bytes"));
        }
        if self.name.trim().is_empty() || self.name.len() > 200 {
            return Err(PolicyError::invalid(&self.id, "name must be 1..=200 bytes"));
        }
        if self.version == 0 {
            return Err(PolicyError::invalid(&self.id, "version must be >= 1"));
        }
        self.thresholds
            .validate()
            .map_err(|error| PolicyError::invalid(&self.id, error.to_string()))?;
        let mut seen = std::collections::HashSet::new();
        for entry in &self.analysis_failure {
            if !seen.insert(entry.event_type) {
                return Err(PolicyError::invalid(
                    &self.id,
                    format!("analysis_failure lists {} twice", entry.event_type),
                ));
            }
        }
        if let Some(gate) = &self.block_gate {
            gate.validate()
                .map_err(|error| PolicyError::invalid(&self.id, error.to_string()))?;
            if gate.enabled && gate.min_confidence < self.thresholds.min_confidence_block {
                return Err(PolicyError::invalid(
                    &self.id,
                    "block_gate.min_confidence must be at least thresholds.min_confidence_block",
                ));
            }
        }
        if let Some(advanced) = &self.advanced {
            if let Some(thresholds) = &advanced.thresholds {
                thresholds
                    .validate()
                    .map_err(|error| PolicyError::invalid(&self.id, error.to_string()))?;
            }
            let mut advanced_seen = std::collections::HashSet::new();
            for entry in &advanced.overrides {
                if !advanced_seen.insert(entry.event_type) {
                    return Err(PolicyError::invalid(
                        &self.id,
                        format!("advanced overrides list {} twice", entry.event_type),
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn failure_policy_for(&self, event_type: EventType) -> Option<&EventTypePolicy> {
        self.analysis_failure
            .iter()
            .find(|entry| entry.event_type == event_type)
    }
}

/// Fallback used when a policy has no explicit entry for an event type.
///
/// High-impact event types are held rather than allowed so that a broken
/// analyser cannot silently disable protection, but nothing is auto-blocked on
/// failure — a false block caused by our own error would be worse than a
/// recorded review.
pub fn default_failure_decision(event_type: EventType) -> PolicyDecision {
    match event_type {
        EventType::ProcessExecution | EventType::ProcessCreated => PolicyDecision::Hold,
        EventType::HttpRequest | EventType::ApiRequest => PolicyDecision::Hold,
        EventType::HttpResponse => PolicyDecision::AllowAndLog,
        EventType::NetworkConnection => PolicyDecision::Hold,
        EventType::FileCreated | EventType::FileModified | EventType::FileDeleted => {
            PolicyDecision::AllowAndLog
        }
        EventType::DnsQuery | EventType::SystemBehavior | EventType::ProcessExited => {
            PolicyDecision::AllowAndLog
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn free_default_is_valid_and_complete() {
        let policy = Policy::free_default();
        policy.validate().unwrap();
        for event_type in EventType::ALL {
            assert!(
                policy.failure_policy_for(event_type).is_some(),
                "missing fallback for {event_type}"
            );
        }
        assert!(policy.advanced.is_none());
    }

    #[test]
    fn rejects_non_monotonic_thresholds() {
        let mut policy = Policy::free_default();
        policy.thresholds.allow_max = 90.0;
        policy.thresholds.log_max = 50.0;
        assert!(policy.validate().is_err());
    }

    #[test]
    fn rejects_out_of_range_thresholds() {
        let mut policy = Policy::free_default();
        policy.thresholds.hold_max = 150.0;
        assert!(policy.validate().is_err());
        policy.thresholds.hold_max = 80.0;
        policy.thresholds.min_confidence_block = 2.0;
        assert!(policy.validate().is_err());
    }

    #[test]
    fn rejects_duplicate_failure_entries() {
        let mut policy = Policy::free_default();
        policy.analysis_failure.push(EventTypePolicy::failure(
            EventType::DnsQuery,
            PolicyDecision::Block,
        ));
        assert!(policy.validate().is_err());
    }

    #[test]
    fn block_gate_is_disabled_by_default_and_validates_bounds() {
        let policy = Policy::free_default();
        assert!(policy.block_gate.is_none());
        let mut policy = Policy::free_default();
        policy.block_gate = Some(BlockGatePolicy {
            enabled: true,
            min_evidence: 1,
            ..BlockGatePolicy::default()
        });
        assert!(policy.validate().is_err());
        policy.block_gate = Some(BlockGatePolicy {
            enabled: true,
            min_evidence: 2,
            min_risk: 60.0,
            min_confidence: 0.70,
        });
        policy.validate().unwrap();
        policy.block_gate.as_mut().unwrap().min_confidence = 0.50;
        assert!(policy.validate().is_err());
    }

    #[test]
    fn block_gate_roundtrips_through_json() {
        let mut policy = Policy::free_default();
        policy.block_gate = Some(BlockGatePolicy {
            enabled: true,
            min_evidence: 3,
            min_risk: 65.0,
            min_confidence: 0.75,
        });
        let raw = serde_json::to_string(&policy).unwrap();
        let parsed: Policy = serde_json::from_str(&raw).unwrap();
        assert_eq!(parsed.block_gate, policy.block_gate);
    }

    #[test]
    fn free_default_never_auto_blocks_on_failure() {
        for event_type in EventType::ALL {
            assert_ne!(default_failure_decision(event_type), PolicyDecision::Block);
        }
    }
}
