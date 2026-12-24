//! Virtual-patch shadow lab.
//!
//! Before a temporary rule is installed, the engine can replay the stored
//! recent events through both the current rule set and a candidate set that
//! includes the patch. The preview is read-only: it installs nothing, writes no
//! detection and stops after a bounded sample. It reports how many historical
//! decisions would become more restrictive so an operator can inspect false
//! positives before choosing a TTL.

use crate::{EngineError, SecurityEngine};
use securitai_policy::PolicyDecision;
use securitai_rules::{Rule, RuleSet};
use serde::Serialize;

const MAX_PREVIEW_EVENTS: usize = 500;
const MAX_SAMPLES: usize = 20;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PatchPreviewSample {
    pub event_type: String,
    pub summary: String,
    pub baseline_decision: PolicyDecision,
    pub candidate_decision: PolicyDecision,
    pub risk_score: f32,
    pub matched_rule_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PatchPreview {
    pub rule_id: String,
    pub rule_name: String,
    pub shadow_only: bool,
    pub installed: bool,
    pub events_considered: usize,
    pub baseline_restrictive: usize,
    pub candidate_restrictive: usize,
    pub newly_restrictive: usize,
    pub newly_allowed: usize,
    pub samples: Vec<PatchPreviewSample>,
    pub warnings: Vec<String>,
    pub summary: String,
}

impl SecurityEngine {
    /// Replays recent stored events against a candidate virtual patch without
    /// installing it. Read-only.
    pub fn preview_virtual_patch(
        &self,
        rule: &Rule,
        limit: usize,
    ) -> Result<PatchPreview, EngineError> {
        rule.validate()?;
        rule.verify_integrity()?;
        let signed = if rule.integrity.is_some() {
            rule.clone()
        } else {
            rule.clone().with_integrity()
        };
        let rules = self.rules_snapshot();
        let policy = self.policy_snapshot();
        let events = self
            .storage()
            .list_events(limit.clamp(1, MAX_PREVIEW_EVENTS))?;
        let mut candidate_rules: Vec<Rule> = rules
            .rules()
            .iter()
            .filter(|existing| existing.id != rule.id)
            .cloned()
            .collect();
        candidate_rules.push(signed.clone());
        let candidate_set = RuleSet::new(candidate_rules)?;

        let mut baseline_restrictive = 0usize;
        let mut candidate_restrictive = 0usize;
        let mut newly_restrictive = 0usize;
        let mut newly_allowed = 0usize;
        let mut samples = Vec::new();
        for stored in &events {
            let (baseline, _) = self.evaluate_with(&stored.event, &rules, &policy)?;
            let (candidate, candidate_assessment) =
                self.evaluate_with(&stored.event, &candidate_set, &policy)?;
            let baseline_is_restrictive = baseline.decision.is_restrictive();
            let candidate_is_restrictive = candidate.decision.is_restrictive();
            if baseline_is_restrictive {
                baseline_restrictive += 1;
            }
            if candidate_is_restrictive {
                candidate_restrictive += 1;
            }
            if !baseline_is_restrictive && candidate_is_restrictive {
                newly_restrictive += 1;
                if samples.len() < MAX_SAMPLES {
                    samples.push(PatchPreviewSample {
                        event_type: stored.event.event_type.as_str().to_string(),
                        summary: stored.event.summary(),
                        baseline_decision: baseline.decision,
                        candidate_decision: candidate.decision,
                        risk_score: candidate_assessment.risk_score,
                        matched_rule_ids: candidate.matched_rule_ids,
                    });
                }
            }
            if baseline_is_restrictive && !candidate_is_restrictive {
                newly_allowed += 1;
            }
        }
        let mut warnings = Vec::new();
        if events.is_empty() {
            warnings.push(
                "no stored events were available; the shadow lab has no evidence for this patch"
                    .to_string(),
            );
        }
        if newly_restrictive > 0 {
            warnings.push(format!(
                "candidate would newly restrict {newly_restrictive} historical event(s); inspect the samples before installing"
            ));
        }
        if !signed.enabled {
            warnings.push(
                "the candidate rule is disabled; the preview will have no effect".to_string(),
            );
        }
        let summary = format!(
            "replayed {} event(s): baseline {} restrictive -> candidate {} restrictive ({} newly restricted, {} newly allowed); nothing was installed",
            events.len(),
            baseline_restrictive,
            candidate_restrictive,
            newly_restrictive,
            newly_allowed
        );
        Ok(PatchPreview {
            rule_id: signed.id,
            rule_name: signed.name,
            shadow_only: true,
            installed: false,
            events_considered: events.len(),
            baseline_restrictive,
            candidate_restrictive,
            newly_restrictive,
            newly_allowed,
            samples,
            warnings,
            summary,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::EngineConfig;
    use securitai_core::{EventSource, EventType, SecurityEvent};

    #[test]
    fn preview_reports_new_restrictions_without_installing() {
        let dir = std::env::temp_dir().join(format!("securitai-patchlab-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let engine = SecurityEngine::bootstrap(EngineConfig::with_data_dir(&dir)).unwrap();
        let benign = SecurityEvent::new(EventSource::Web, EventType::HttpRequest)
            .with_feature("method", "GET")
            .with_feature("path", "/search")
            .with_feature("url", "https://example.test/search")
            .with_feature("query", "q=hello+world");
        let evaluated = engine.evaluate(&benign).unwrap();
        assert!(!evaluated.decision().is_restrictive());

        let rule_json = r#"[{
            "id": "lab.hello",
            "name": "Lab hello",
            "event_types": ["http_request"],
            "conditions": [{"field": "features.query", "op": "contains", "value": "hello"}],
            "risk_score": 70,
            "action": "review"
        }]"#;
        let rule = securitai_rules::load_rules(rule_json)
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        let rules_before = engine.storage().list_rules().unwrap().len();
        let preview = engine.preview_virtual_patch(&rule, 50).unwrap();
        assert!(preview.shadow_only);
        assert!(!preview.installed);
        assert_eq!(preview.events_considered, 1);
        assert_eq!(preview.newly_restrictive, 1);
        assert_eq!(preview.samples.len(), 1);
        assert!(preview.samples[0].candidate_decision.is_restrictive());
        assert!(preview
            .warnings
            .iter()
            .any(|item| item.contains("newly restrict")));
        assert!(engine.list_virtual_patches().unwrap().is_empty());
        assert_eq!(engine.storage().list_rules().unwrap().len(), rules_before);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
