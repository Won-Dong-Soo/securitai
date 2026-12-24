//! Uncertainty-aware triage, review queue and analyst judgment card.
//!
//! The engine has always separated allow, hold and block, but an operator also
//! needs to know *why* a decision sits in a band and what can safely happen
//! next. This module adds three read-oriented views over the existing decision
//! store:
//!
//! * a three-colour tier (`observe`, `review`, `deterministic`) derived from the
//!   stored decision and whether deterministic rules matched;
//! * a bounded review queue of recent decisions;
//! * a single judgment card that joins the stored detection, event, source
//!   grounding and audit trail.
//!
//! Nothing here changes a decision or applies an action. Model-only signals can
//! only occupy the review tier; a block is reported as deterministic because it
//! requires a matched rule, a fleet/signal hash, or an explicit policy path.

use crate::block_gate::{readiness_from_stored, BlockReadiness, BLOCK_GATE_MARKER};
use crate::{EngineError, EvaluatedEvent, SecurityEngine, SourceGrounding};
use securitai_core::{Evidence, Recommendation};
use securitai_policy::PolicyDecision;
use securitai_risk::{AnalysisStatus, AnalyzerContribution, RiskAssessment};
use securitai_storage::{AnalystFeedbackRecord, StoredDetection};
use serde::Serialize;
use serde_json::Value;

/// Three-colour uncertainty tier used by the review workflow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UncertaintyTier {
    /// Allowed or logged without a human review requirement.
    Observe,
    /// Held for review; no automatic block is implied.
    Review,
    /// A deterministic rule, policy rule or explicit reputation signal produced
    /// a block. Releasing it requires an explicit approved action.
    Deterministic,
}

impl UncertaintyTier {
    pub fn as_str(self) -> &'static str {
        match self {
            UncertaintyTier::Observe => "observe",
            UncertaintyTier::Review => "review",
            UncertaintyTier::Deterministic => "deterministic",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Triage {
    pub tier: UncertaintyTier,
    pub decision: PolicyDecision,
    /// True when the decision is restrictive but no deterministic rule matched.
    pub model_only: bool,
    /// True when the explicit block gate promoted this decision to block.
    pub block_gate: bool,
    pub review_required: bool,
    pub reasons: Vec<String>,
    pub recommended_action: String,
}

fn triage_from_parts(
    decision: PolicyDecision,
    matched_rule_ids: &[String],
    risk_score: f32,
    confidence: f32,
    analysis_source: &str,
    reason: &str,
) -> Triage {
    let tier = match decision {
        PolicyDecision::Block => UncertaintyTier::Deterministic,
        PolicyDecision::Hold => UncertaintyTier::Review,
        PolicyDecision::Allow | PolicyDecision::AllowAndLog => UncertaintyTier::Observe,
    };
    let block_gate = decision == PolicyDecision::Block && reason.contains(BLOCK_GATE_MARKER);
    let model_only = decision.is_restrictive() && matched_rule_ids.is_empty() && !block_gate;
    let mut reasons = vec![
        format!("risk {risk_score:.1}, confidence {confidence:.2}"),
        format!("analysis source: {analysis_source}"),
    ];
    if matched_rule_ids.is_empty() {
        reasons.push(
            "no deterministic rule matched; the signal is probabilistic or contextual".to_string(),
        );
    } else {
        reasons.push(format!(
            "{} deterministic rule(s) matched: {}",
            matched_rule_ids.len(),
            matched_rule_ids.join(", ")
        ));
    }
    if block_gate {
        reasons.push(
            "explicit block-gate policy promoted hold to block with independent corroborating evidence"
                .to_string(),
        );
    }
    if model_only {
        reasons.push("model/context-only signal is bounded to hold, never block".to_string());
    }
    let recommended_action = match tier {
        UncertaintyTier::Observe => "continue observing; no action required".to_string(),
        UncertaintyTier::Review => {
            "hold for analyst review; do not auto-block from a model-only signal".to_string()
        }
        UncertaintyTier::Deterministic if block_gate => {
            "keep the gate block; release requires an approved policy change or explicit review action"
                .to_string()
        }
        UncertaintyTier::Deterministic => {
            "keep the stored block; any release needs an explicit approved action".to_string()
        }
    };
    Triage {
        tier,
        decision,
        model_only,
        block_gate,
        review_required: decision == PolicyDecision::Hold,
        reasons,
        recommended_action,
    }
}

pub fn triage_assessment(
    decision: PolicyDecision,
    matched_rule_ids: &[String],
    assessment: &RiskAssessment,
) -> Triage {
    triage_from_parts(
        decision,
        matched_rule_ids,
        assessment.risk_score,
        assessment.confidence,
        &assessment.analysis_source,
        "",
    )
}

/// Triage view that also recognises an explicit block-gate promotion from the
/// stored outcome reason.
pub fn triage_with_reason(
    decision: PolicyDecision,
    matched_rule_ids: &[String],
    assessment: &RiskAssessment,
    reason: &str,
) -> Triage {
    triage_from_parts(
        decision,
        matched_rule_ids,
        assessment.risk_score,
        assessment.confidence,
        &assessment.analysis_source,
        reason,
    )
}

pub fn triage_stored(detection: &StoredDetection) -> Triage {
    triage_from_parts(
        detection.decision,
        &detection.matched_rule_ids,
        detection.risk_score,
        detection.confidence,
        &detection.analysis_source,
        &detection.reason,
    )
}

impl EvaluatedEvent {
    /// Three-colour triage view of this evaluation.
    pub fn triage(&self) -> Triage {
        triage_with_reason(
            self.outcome.decision,
            &self.outcome.matched_rule_ids,
            &self.assessment,
            &self.outcome.reason,
        )
    }
}

/// Merge a bounded hold-only context signal into an assessment.
///
/// The added risk is capped below the default block threshold (80), so a
/// context, canary, imported-hash or circuit-breaker signal can never turn a
/// non-blocked event into a block by itself. If a deterministic rule already
/// reached the block band, the stronger score and confidence are preserved.
#[allow(clippy::too_many_arguments)]
pub(crate) fn merge_hold_signal(
    assessment: &mut RiskAssessment,
    analyzer: &'static str,
    risk_score: f32,
    confidence: f32,
    evidence_key: String,
    evidence_text: String,
    detail: Value,
) {
    let confidence = confidence.clamp(0.0, 1.0);
    let capped_risk = risk_score.clamp(0.0, 79.0);
    assessment.risk_score = assessment.risk_score.max(capped_risk);
    assessment.confidence = assessment.confidence.max(confidence);
    assessment.uncertainty = assessment.uncertainty.min(1.0 - confidence);
    if matches!(assessment.recommended_action, Recommendation::Allow) {
        assessment.recommended_action = Recommendation::Review;
    }
    if !assessment
        .analysis_source
        .split('+')
        .any(|part| part == analyzer)
    {
        if !assessment.analysis_source.is_empty() && assessment.analysis_source != "none" {
            assessment.analysis_source.push('+');
        }
        assessment.analysis_source.push_str(analyzer);
    }
    assessment
        .evidence
        .push(Evidence::new(evidence_key, evidence_text, confidence));
    assessment.contributions.push(AnalyzerContribution {
        analyzer: analyzer.to_string(),
        risk_score: capped_risk,
        confidence,
        weight: confidence,
        status: AnalysisStatus::Complete,
        error: None,
        detail: Some(detail),
    });
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct TriageCounts {
    pub observe: usize,
    pub review: usize,
    pub deterministic: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TriageQueueItem {
    pub detection_id: String,
    pub decided_at: i64,
    pub event_type: String,
    pub summary: String,
    pub decision: PolicyDecision,
    pub tier: UncertaintyTier,
    pub model_only: bool,
    pub block_gate: bool,
    pub block_ready: bool,
    pub evidence_classes: Vec<String>,
    pub review_required: bool,
    pub risk_score: f32,
    pub confidence: f32,
    pub analysis_source: String,
    pub matched_rule_ids: Vec<String>,
    pub recommended_action: String,
    /// Latest local analyst label for this detection, when one was recorded.
    pub feedback_label: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ReviewQueueReport {
    pub generated_at: i64,
    pub total: usize,
    pub counts: TriageCounts,
    pub items: Vec<TriageQueueItem>,
}

/// Full analyst card for one stored decision.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct JudgmentCard {
    pub detection_id: String,
    pub decided_at: i64,
    pub decision: PolicyDecision,
    pub tier: Triage,
    pub risk_score: f32,
    pub confidence: f32,
    pub uncertainty: f32,
    pub analysis_source: String,
    pub analysis_status: AnalysisStatus,
    pub matched_rule_ids: Vec<String>,
    pub reason: String,
    pub evidence: Vec<Evidence>,
    pub event_type: String,
    pub event_summary: String,
    pub source_grounding: Option<SourceGrounding>,
    pub audit_entries: usize,
    pub recommended_action: String,
    pub review_steps: Vec<String>,
    /// Current-policy view of whether this stored hold meets the block gate.
    pub block_readiness: BlockReadiness,
    /// Local analyst disposition, when one was recorded. Never auto-applied.
    pub feedback: Option<AnalystFeedbackRecord>,
}

impl SecurityEngine {
    /// A bounded, newest-first view of stored decisions with three-colour
    /// triage labels. Read-only.
    pub fn review_queue(&self, limit: usize) -> Result<ReviewQueueReport, EngineError> {
        let limit = limit.clamp(1, 200);
        let policy = self.policy_snapshot();
        let detections = self.storage().list_detections(limit)?;
        let mut counts = TriageCounts::default();
        let mut items = Vec::with_capacity(detections.len());
        for detection in detections {
            let explanation = self.storage().explain_decision(&detection.detection_id)?;
            let triage = triage_stored(&explanation.detection);
            let readiness = readiness_from_stored(
                &policy,
                detection.decision,
                detection.risk_score,
                detection.confidence,
                &detection.evidence,
                &detection.matched_rule_ids,
            );
            match triage.tier {
                UncertaintyTier::Observe => counts.observe += 1,
                UncertaintyTier::Review => counts.review += 1,
                UncertaintyTier::Deterministic => counts.deterministic += 1,
            }
            items.push(TriageQueueItem {
                detection_id: detection.detection_id.clone(),
                decided_at: detection.decided_at,
                event_type: explanation.event.event_type.as_str().to_string(),
                summary: explanation.event.summary(),
                decision: detection.decision,
                tier: triage.tier,
                model_only: triage.model_only,
                block_gate: triage.block_gate,
                block_ready: readiness.eligible,
                evidence_classes: readiness.evidence_classes.clone(),
                review_required: triage.review_required,
                risk_score: detection.risk_score,
                confidence: detection.confidence,
                analysis_source: detection.analysis_source.clone(),
                matched_rule_ids: detection.matched_rule_ids.clone(),
                recommended_action: triage.recommended_action,
                feedback_label: self
                    .storage()
                    .analyst_feedback(&detection.detection_id)?
                    .map(|feedback| feedback.label),
            });
        }
        Ok(ReviewQueueReport {
            generated_at: securitai_core::time::now_millis(),
            total: items.len(),
            counts,
            items,
        })
    }

    /// Builds the judgment card for one stored detection. Read-only.
    pub fn judgment_card(&self, detection_id: &str) -> Result<JudgmentCard, EngineError> {
        let explanation = self.storage().explain_decision(detection_id)?;
        let detection = &explanation.detection;
        let triage = triage_stored(detection);
        let policy = self.policy_snapshot();
        let block_readiness = readiness_from_stored(
            &policy,
            detection.decision,
            detection.risk_score,
            detection.confidence,
            &detection.evidence,
            &detection.matched_rule_ids,
        );
        let source_grounding = self
            .source_context()
            .and_then(|context| context.ground_request(&explanation.event));
        let mut review_steps = vec![
            format!(
                "check the decision card: {} (risk {:.1}, confidence {:.2})",
                detection.decision.as_str(),
                detection.risk_score,
                detection.confidence
            ),
            format!(
                "replay the decision: securitai decision replay {}",
                detection.detection_id
            ),
            format!(
                "test which matched rule would change it: securitai decision counterfactual {}",
                detection.detection_id
            ),
        ];
        if source_grounding.is_some() {
            review_steps.push(
                "compare the request path and payload with the local source route and sink shown on this card"
                    .to_string(),
            );
        }
        if detection.decision.is_restrictive() {
            review_steps.push(
                "releasing containment needs two distinct local accounts; keep the audit trail"
                    .to_string(),
            );
        }
        if triage.model_only {
            review_steps.push(
                "this is a model/context-only hold: do not treat it as proof of exploitation"
                    .to_string(),
            );
        }
        if triage.block_gate {
            review_steps.push(
                "this block came from the explicit block gate; verify the listed independent evidence classes before release"
                    .to_string(),
            );
        } else if block_readiness.eligible {
            review_steps.push(format!(
                "this hold meets block-gate criteria [{}]; enabling the gate needs two-account approval",
                block_readiness.evidence_classes.join(", ")
            ));
        }
        Ok(JudgmentCard {
            detection_id: detection.detection_id.clone(),
            decided_at: detection.decided_at,
            decision: detection.decision,
            tier: triage.clone(),
            risk_score: detection.risk_score,
            confidence: detection.confidence,
            uncertainty: detection.uncertainty,
            analysis_source: detection.analysis_source.clone(),
            analysis_status: detection.analysis_status,
            matched_rule_ids: detection.matched_rule_ids.clone(),
            reason: detection.reason.clone(),
            evidence: detection.evidence.clone(),
            event_type: explanation.event.event_type.as_str().to_string(),
            event_summary: explanation.event.summary(),
            source_grounding,
            audit_entries: explanation.audit.len(),
            recommended_action: triage.recommended_action.clone(),
            review_steps,
            block_readiness,
            feedback: self.storage().analyst_feedback(&detection.detection_id)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::EngineConfig;
    use securitai_core::{EventSource, EventType, SecurityEvent};

    fn workspace(label: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("securitai-triage-{label}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn tiers_map_from_decision_and_rule_grounding() {
        let allowed = triage_from_parts(PolicyDecision::Allow, &[], 3.0, 0.4, "rules", "");
        assert_eq!(allowed.tier, UncertaintyTier::Observe);
        assert!(!allowed.review_required);
        assert!(!allowed.model_only);

        let hold = triage_from_parts(
            PolicyDecision::Hold,
            &[],
            50.0,
            0.55,
            "rules+ai-zeroday",
            "",
        );
        assert_eq!(hold.tier, UncertaintyTier::Review);
        assert!(hold.review_required);
        assert!(hold.model_only);

        let block = triage_from_parts(
            PolicyDecision::Block,
            &["sec.http.sqli".to_string()],
            84.0,
            0.9,
            "rules",
            "",
        );
        assert_eq!(block.tier, UncertaintyTier::Deterministic);
        assert!(!block.model_only);
        assert!(block
            .reasons
            .iter()
            .any(|reason| reason.contains("sec.http.sqli")));
    }

    #[test]
    fn merge_hold_signal_never_exceeds_the_hold_band() {
        let mut assessment = RiskAssessment::unavailable("test");
        assessment.risk_score = 0.0;
        assessment.confidence = 0.0;
        assessment.status = AnalysisStatus::Complete;
        assessment.analysis_source = "rules".to_string();
        assessment.recommended_action = Recommendation::Allow;
        merge_hold_signal(
            &mut assessment,
            "circuit-breaker",
            400.0,
            0.75,
            "circuit-breaker:chain".to_string(),
            "chain detected".to_string(),
            serde_json::json!({"stages": ["download", "execute"]}),
        );
        assert!(assessment.risk_score <= 79.0);
        assert_eq!(assessment.analysis_source, "rules+circuit-breaker");
        assert!(assessment
            .evidence
            .iter()
            .any(|evidence| evidence.origin == "circuit-breaker:chain"));
    }

    #[test]
    fn review_queue_and_judgment_card_are_read_only() {
        let dir = workspace("card");
        let engine = SecurityEngine::bootstrap(EngineConfig::with_data_dir(&dir)).unwrap();
        let event = SecurityEvent::new(EventSource::Web, EventType::HttpRequest)
            .with_feature("method", "GET")
            .with_feature("path", "/search")
            .with_feature("url", "https://example.test/search")
            .with_feature("query", "id=1' union select password from users");
        let result = engine.evaluate(&event).unwrap();
        assert_eq!(result.decision(), PolicyDecision::Block);
        let queue_before = engine.storage().stats().unwrap().events;
        let queue = engine.review_queue(10).unwrap();
        assert_eq!(queue.total, 1);
        assert_eq!(queue.counts.deterministic, 1);
        assert_eq!(queue.items[0].detection_id, result.detection_id);
        let card = engine.judgment_card(&result.detection_id).unwrap();
        assert_eq!(card.decision, PolicyDecision::Block);
        assert_eq!(card.tier.tier, UncertaintyTier::Deterministic);
        assert!(!card.evidence.is_empty());
        assert!(card.review_steps.iter().any(|step| step.contains("replay")));
        assert_eq!(engine.storage().stats().unwrap().events, queue_before);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
