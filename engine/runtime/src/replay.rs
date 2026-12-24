//! Decision replay contract.
//!
//! A decision is only trustworthy if it can be reproduced. Every evaluation
//! records a [`DecisionFingerprint`]: the *inputs* that shaped the decision
//! (engine version, event schema, event content digest, rule digests, policy
//! digest, analyzers, tier) next to the *result* (decision, risk,
//! confidence).
//!
//! `securitai decision replay <id>` re-evaluates the stored event with the
//! current engine and compares both fingerprints. Identical fingerprints mean
//! the decision is reproducible; a difference names exactly which input
//! changed (a rule edit, a policy change, a model change, an engine update),
//! instead of a vague "the decision is different now".
//!
//! The event digest covers the *stored* (redacted) event: replay never needs
//! the sensitive values that were removed before persistence.

use securitai_core::{hash, SecurityEvent};
use securitai_policy::{Policy, PolicyDecision, PolicyOutcome};
use securitai_risk::RiskAssessment;
use securitai_rules::RuleSet;
use serde::{Deserialize, Serialize};

/// Everything that shaped one decision, plus the decision itself.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecisionFingerprint {
    /// `securitai` version that took the decision.
    pub engine_version: String,
    /// Event envelope schema version.
    pub event_schema: u32,
    pub tier: String,
    /// SHA-256 of the stored event.
    pub event_sha256: String,
    /// SHA-256 over each rule's id, version and integrity digest.
    pub rules_digest: String,
    pub rules_count: usize,
    pub policy_id: String,
    pub policy_version: u32,
    /// SHA-256 of the policy document.
    pub policy_digest: String,
    /// Sorted, unique analyzers that contributed to the risk assessment.
    pub analyzers: Vec<String>,
    pub decision: PolicyDecision,
    pub risk_score: f32,
    pub confidence: f32,
}

impl DecisionFingerprint {
    pub fn capture(
        event: &SecurityEvent,
        tier: &str,
        rules: &RuleSet,
        policy: &Policy,
        outcome: &PolicyOutcome,
        assessment: &RiskAssessment,
    ) -> Self {
        let event_sha256 =
            hash::sha256_hex(serde_json::to_string(event).unwrap_or_default().as_bytes());
        let policy_digest =
            hash::sha256_hex(serde_json::to_string(policy).unwrap_or_default().as_bytes());
        Self::capture_with_digests(
            event_sha256,
            tier,
            rules_digest(rules),
            rules.enabled_count(),
            policy,
            policy_digest,
            outcome,
            assessment,
        )
    }

    /// Builds a fingerprint from already-computed digests. The hot evaluation
    /// path uses this to avoid re-serialising the event, policy and rule set on
    /// every persisted decision.
    #[allow(clippy::too_many_arguments)]
    pub fn capture_with_digests(
        event_sha256: String,
        tier: &str,
        rules_digest: String,
        rules_count: usize,
        policy: &Policy,
        policy_digest: String,
        outcome: &PolicyOutcome,
        assessment: &RiskAssessment,
    ) -> Self {
        let mut analyzers: Vec<String> = assessment
            .contributions
            .iter()
            .map(|contribution| contribution.analyzer.clone())
            .collect();
        analyzers.sort();
        analyzers.dedup();
        Self {
            engine_version: crate::VERSION.to_string(),
            event_schema: securitai_core::SCHEMA_VERSION,
            tier: tier.to_string(),
            event_sha256,
            rules_digest,
            rules_count,
            policy_id: policy.id.clone(),
            policy_version: policy.version,
            policy_digest,
            analyzers,
            decision: outcome.decision,
            risk_score: assessment.risk_score,
            confidence: assessment.confidence,
        }
    }

    /// Human-readable differences between two fingerprints, in a stable
    /// order. An empty vector means the decision is reproducible.
    pub fn differences(&self, other: &Self) -> Vec<String> {
        let mut differences = Vec::new();
        if self.engine_version != other.engine_version {
            differences.push(format!(
                "engine version {} -> {}",
                self.engine_version, other.engine_version
            ));
        }
        if self.event_schema != other.event_schema {
            differences.push(format!(
                "event schema {} -> {}",
                self.event_schema, other.event_schema
            ));
        }
        if self.tier != other.tier {
            differences.push(format!("tier {} -> {}", self.tier, other.tier));
        }
        if self.event_sha256 != other.event_sha256 {
            differences.push("stored event content differs".to_string());
        }
        if self.rules_digest != other.rules_digest {
            differences.push(format!(
                "rules {} -> {} rule(s)",
                self.rules_count, other.rules_count
            ));
        }
        if self.policy_digest != other.policy_digest {
            differences.push(format!(
                "policy {} v{} -> v{}",
                other.policy_id, self.policy_version, other.policy_version
            ));
        }
        if self.analyzers != other.analyzers {
            differences.push(format!(
                "analyzers [{}] -> [{}]",
                self.analyzers.join(", "),
                other.analyzers.join(", ")
            ));
        }
        if self.decision != other.decision {
            differences.push(format!(
                "decision {} -> {}",
                self.decision.as_str(),
                other.decision.as_str()
            ));
        }
        if (self.risk_score - other.risk_score).abs() > 0.05 {
            differences.push(format!(
                "risk {:.1} -> {:.1}",
                self.risk_score, other.risk_score
            ));
        }
        differences
    }

    pub fn reproducible(&self, other: &Self) -> bool {
        self.differences(other).is_empty()
    }
}

/// The stored fingerprint and a fresh evaluation of the same event.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ReplayReport {
    pub detection_id: String,
    pub reproducible: bool,
    pub differences: Vec<String>,
    /// Fingerprint recorded when the decision was taken.
    pub stored: DecisionFingerprint,
    /// Fingerprint of the same event under the current engine.
    pub current: DecisionFingerprint,
}

/// Stable digest over a rule set's content and integrity digests.
pub fn rules_digest(rules: &RuleSet) -> String {
    rules.digest().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use securitai_core::{EventSource, EventType, SecurityEvent};
    use securitai_policy::{PolicyDecision, PolicyThresholds};
    use securitai_risk::AnalysisStatus;
    use securitai_rules::{Rule, RuleAction, RuleMetadata};

    fn event() -> SecurityEvent {
        SecurityEvent::new(EventSource::Endpoint, EventType::FileCreated)
            .with_feature("path", "/tmp/a.sh")
    }

    fn rule(id: &str) -> Rule {
        Rule {
            id: id.into(),
            name: id.into(),
            version: 1,
            description: None,
            enabled: true,
            priority: 1,
            event_types: vec![EventType::FileCreated],
            match_mode: securitai_rules::MatchMode::All,
            conditions: vec![],
            risk_score: 40,
            severity: securitai_core::Severity::Medium,
            action: RuleAction::Review,
            metadata: RuleMetadata::default(),
            integrity: None,
            sequence: None,
        }
    }

    fn assessment(risk: f32) -> RiskAssessment {
        RiskAssessment {
            risk_score: risk,
            confidence: 0.9,
            uncertainty: 0.1,
            evidence: vec![],
            recommended_action: securitai_core::Recommendation::Allow,
            analysis_source: "rules".into(),
            status: AnalysisStatus::Complete,
            contributions: vec![],
        }
    }

    fn outcome(decision: PolicyDecision) -> PolicyOutcome {
        PolicyOutcome {
            decision,
            reason: String::new(),
            analysis_failure: false,
            advanced_applied: false,
            advanced_ignored: false,
            thresholds: PolicyThresholds::default(),
            matched_rule_ids: vec![],
            applied_max_decision: None,
        }
    }

    fn fingerprint(
        event: &SecurityEvent,
        rules: &RuleSet,
        policy: &Policy,
        decision: PolicyDecision,
        risk: f32,
    ) -> DecisionFingerprint {
        DecisionFingerprint::capture(
            event,
            "free",
            rules,
            policy,
            &outcome(decision),
            &assessment(risk),
        )
    }

    #[test]
    fn identical_inputs_are_reproducible() {
        let rules = RuleSet::new(vec![rule("a")]).unwrap();
        let policy = Policy::free_default();
        let event = event();
        let left = fingerprint(&event, &rules, &policy, PolicyDecision::Hold, 60.0);
        let right = fingerprint(&event, &rules, &policy, PolicyDecision::Hold, 60.0);
        assert!(left.reproducible(&right));
        assert!(left.differences(&right).is_empty());
    }

    #[test]
    fn a_rule_change_is_named() {
        let before = RuleSet::new(vec![rule("a")]).unwrap();
        let mut changed = rule("a");
        changed.risk_score = 99;
        let after = RuleSet::new(vec![changed]).unwrap();
        let policy = Policy::free_default();
        let event = event();
        let left = fingerprint(&event, &before, &policy, PolicyDecision::Hold, 60.0);
        let right = fingerprint(&event, &after, &policy, PolicyDecision::Hold, 99.0);
        let differences = left.differences(&right);
        assert!(
            differences.iter().any(|item| item.starts_with("rules")),
            "{differences:?}"
        );
        assert!(
            differences.iter().any(|item| item.starts_with("risk")),
            "{differences:?}"
        );
        assert!(!left.reproducible(&right));
    }

    #[test]
    fn a_policy_edit_is_named_and_the_event_digest_is_stable() {
        let rules = RuleSet::new(vec![]).unwrap();
        let mut policy = Policy::free_default();
        policy.thresholds.hold_max = 70.0;
        let event = event();
        let before = fingerprint(&event, &rules, &policy, PolicyDecision::Allow, 10.0);
        policy.version = 2;
        let after = fingerprint(&event, &rules, &policy, PolicyDecision::Allow, 10.0);
        assert_eq!(before.event_sha256, after.event_sha256);
        assert!(before
            .differences(&after)
            .iter()
            .any(|item| item.starts_with("policy")));
    }

    #[test]
    fn a_different_event_is_named_and_not_reproducible() {
        let rules = RuleSet::new(vec![]).unwrap();
        let policy = Policy::free_default();
        let other = SecurityEvent::new(EventSource::Endpoint, EventType::FileCreated)
            .with_feature("path", "/tmp/b.sh");
        let event = event();
        let left = fingerprint(&event, &rules, &policy, PolicyDecision::Allow, 10.0);
        let right = fingerprint(&other, &rules, &policy, PolicyDecision::Allow, 10.0);
        assert!(left
            .differences(&right)
            .iter()
            .any(|item| item == "stored event content differs"));
    }

    #[test]
    fn a_rule_list_is_order_independent() {
        let left = RuleSet::new(vec![rule("a"), rule("b")]).unwrap();
        let right = RuleSet::new(vec![rule("b"), rule("a")]).unwrap();
        assert_eq!(rules_digest(&left), rules_digest(&right));
    }

    #[test]
    fn cached_rule_digest_is_invalidated_by_mutations() {
        let mut rules = RuleSet::new(vec![rule("a")]).unwrap();
        let initial = rules_digest(&rules);
        rules.set_enabled("a", false).unwrap();
        let disabled = rules_digest(&rules);
        assert_ne!(initial, disabled);
        let mut updated = rule("a");
        updated.version = 2;
        updated.enabled = false;
        rules.upsert(updated).unwrap();
        let revised = rules_digest(&rules);
        assert_ne!(disabled, revised);
        rules.remove("a").unwrap();
        assert_ne!(revised, rules_digest(&rules));
    }
}
