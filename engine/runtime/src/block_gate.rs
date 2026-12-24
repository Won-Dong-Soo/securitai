//! Explicit corroborated block gate.
//!
//! The zero-day operations layer adds several bounded signals: source canaries,
//! a behaviour circuit breaker, imported hashed signals, source data flows and
//! probabilistic models. Each one stays in the hold band by itself. This module
//! adds the single place where a `hold` can become a `block`:
//!
//! * the operator must enable the gate through an approved policy update;
//! * the base decision must still be `hold` (no analysis failure, no policy
//!   ceiling below `block`);
//! * at least two independent evidence classes must be present;
//! * at least one class must be a deterministic anchor: a matched rule, a
//!   complete four-stage behaviour chain or a source canary;
//! * aggregate risk and confidence must reach the configured floors.
//!
//! A model, imported signal, source-flow or canary signal alone can never
//! satisfy the gate. The gate changes only the final `PolicyOutcome`; it never
//! edits the assessment, rules, models or feedback labels. Every promotion is
//! recorded in the decision reason, the audit log and the returned
//! [`BlockGateReport`].

use crate::{EngineError, SecurityEngine};
use securitai_core::Evidence;
use securitai_policy::{BlockGatePolicy, Policy, PolicyDecision, PolicyOutcome};
use securitai_risk::{AnalysisStatus, AnalyzerContribution, RiskAssessment};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Marker written into promoted decision reasons. Triage and status use it to
/// recognise a block produced by this gate instead of a rule score.
pub const BLOCK_GATE_MARKER: &str = "block-gate:";
/// Analyzer id reserved for future structured gate evidence. The gate itself
/// does not add a risk contribution, so it never changes the risk score.
pub const BLOCK_GATE_ANALYZER: &str = "block-gate";
/// Required stages for a behaviour-chain anchor.
const FULL_CHAIN: [&str; 4] = ["download", "execute", "persist", "exfil"];

/// One independent class of evidence the gate can count.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockEvidenceClass {
    /// A deterministic rule matched.
    DeterministicRule,
    /// The behaviour circuit breaker saw download → execute → persist → exfil.
    CircuitChain,
    /// A request reached a deterministic source-derived canary path.
    CanaryRoute,
    /// A verified imported hashed signal matched.
    ImportedSignal,
    /// A source route grounded a request through a tainted route-local flow.
    SourceFlow,
    /// A local AI model produced a calibrated positive.
    ModelSignal,
}

impl BlockEvidenceClass {
    pub const ALL: [BlockEvidenceClass; 6] = [
        BlockEvidenceClass::DeterministicRule,
        BlockEvidenceClass::CircuitChain,
        BlockEvidenceClass::CanaryRoute,
        BlockEvidenceClass::ImportedSignal,
        BlockEvidenceClass::SourceFlow,
        BlockEvidenceClass::ModelSignal,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            BlockEvidenceClass::DeterministicRule => "deterministic_rule",
            BlockEvidenceClass::CircuitChain => "circuit_chain",
            BlockEvidenceClass::CanaryRoute => "canary_route",
            BlockEvidenceClass::ImportedSignal => "imported_signal",
            BlockEvidenceClass::SourceFlow => "source_flow",
            BlockEvidenceClass::ModelSignal => "model_signal",
        }
    }

    /// Anchors cannot be produced by a probabilistic model or a remote bundle
    /// alone. At least one anchor must back every promoted block.
    pub fn is_deterministic_anchor(self) -> bool {
        matches!(
            self,
            BlockEvidenceClass::DeterministicRule
                | BlockEvidenceClass::CircuitChain
                | BlockEvidenceClass::CanaryRoute
        )
    }
}

/// Evidence class with the small identifiers that produced it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockEvidence {
    pub class: BlockEvidenceClass,
    pub anchor: bool,
    pub sources: Vec<String>,
}

/// Why the gate promoted, or declined to promote, one evaluation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BlockGateReport {
    pub configured: bool,
    pub enabled: bool,
    pub promoted: bool,
    pub decision_before: PolicyDecision,
    pub decision_after: PolicyDecision,
    pub evidence_classes: Vec<String>,
    pub evidence: Vec<BlockEvidence>,
    pub independent_classes: usize,
    pub required_classes: u8,
    pub deterministic_anchor: bool,
    pub risk_score: f32,
    pub confidence: f32,
    pub min_risk: f32,
    pub min_confidence: f32,
    pub reasons: Vec<String>,
}

impl BlockGateReport {
    /// True when this evaluation's decision came from the gate.
    pub fn promoted_here(&self) -> bool {
        self.promoted
            && self.decision_before == PolicyDecision::Hold
            && self.decision_after == PolicyDecision::Block
    }
}

/// Read-only readiness view for a stored detection under the current policy.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct BlockReadiness {
    pub eligible: bool,
    pub evidence_classes: Vec<String>,
    pub independent_classes: usize,
    pub deterministic_anchor: bool,
    pub required_classes: u8,
    pub risk_meets_floor: bool,
    pub confidence_meets_floor: bool,
    pub min_risk: f32,
    pub min_confidence: f32,
    pub note: String,
}

/// One recent decision produced by the block gate.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct BlockGateBlockSummary {
    pub detection_id: String,
    pub decided_at: i64,
    pub event_type: String,
    pub risk_score: f32,
    pub confidence: f32,
    pub matched_rule_ids: Vec<String>,
    pub evidence_classes: Vec<String>,
    pub reason: String,
}

/// Current configuration and recent promotions.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct BlockGateStatus {
    pub generated_at: i64,
    pub policy_id: String,
    pub policy_version: u32,
    pub configured: bool,
    pub enabled: bool,
    pub config: BlockGatePolicy,
    pub recent_limit: usize,
    pub recent_gate_blocks: Vec<BlockGateBlockSummary>,
    pub recent_gate_block_count: usize,
    pub evidence_classes: Vec<String>,
    pub limitations: Vec<String>,
}

fn push_source(
    map: &mut BTreeMap<BlockEvidenceClass, Vec<String>>,
    class: BlockEvidenceClass,
    source: impl Into<String>,
) {
    let sources = map.entry(class).or_default();
    let source = source.into();
    if !sources.contains(&source) {
        sources.push(source);
    }
}

fn is_model_analyzer(analyzer: &str) -> bool {
    matches!(
        analyzer,
        "ai-http-semantic"
            | "ai-tcp-semantic"
            | "ai-smb-structural"
            | "ai-zeroday"
            | "ai-http-static"
    )
}

fn circuit_detail_is_complete(detail: Option<&serde_json::Value>) -> Option<String> {
    let detail = detail?;
    let stages = detail.get("stages")?.as_array()?;
    let present: Vec<String> = stages
        .iter()
        .filter_map(serde_json::Value::as_str)
        .map(str::to_ascii_lowercase)
        .collect();
    let complete = FULL_CHAIN
        .iter()
        .all(|stage| present.iter().any(|value| value == stage));
    if !complete {
        return None;
    }
    Some(
        detail
            .get("context_key")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("circuit-chain")
            .to_string(),
    )
}

fn source_flow_present(detail: Option<&serde_json::Value>) -> bool {
    detail
        .and_then(|value| value.get("flow"))
        .is_some_and(|flow| flow.is_object())
}

fn source_flow_detail(detail: Option<&serde_json::Value>) -> Option<String> {
    let flow = detail?.get("flow")?;
    if !flow.is_object() {
        return None;
    }
    let route = flow
        .get("route")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("route");
    let sink = flow
        .get("sink")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("sink");
    let variable = flow
        .get("variable")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("input");
    Some(format!("{route}:{variable}->{sink}"))
}

fn build_evidence(map: BTreeMap<BlockEvidenceClass, Vec<String>>) -> Vec<BlockEvidence> {
    map.into_iter()
        .map(|(class, mut sources)| {
            sources.sort();
            sources.dedup();
            BlockEvidence {
                class,
                anchor: class.is_deterministic_anchor(),
                sources,
            }
        })
        .collect()
}

/// Collects evidence classes from a live risk assessment.
pub fn collect_evidence_from_assessment(
    assessment: &RiskAssessment,
    matched_rule_ids: &[String],
) -> Vec<BlockEvidence> {
    let mut map: BTreeMap<BlockEvidenceClass, Vec<String>> = BTreeMap::new();
    for rule_id in matched_rule_ids {
        push_source(
            &mut map,
            BlockEvidenceClass::DeterministicRule,
            rule_id.clone(),
        );
    }
    for AnalyzerContribution {
        analyzer,
        risk_score,
        confidence,
        status,
        detail,
        ..
    } in &assessment.contributions
    {
        match analyzer.as_str() {
            "circuit-breaker" => {
                if let Some(source) = circuit_detail_is_complete(detail.as_ref()) {
                    push_source(&mut map, BlockEvidenceClass::CircuitChain, source);
                }
            }
            "source-canary" => {
                let source = detail
                    .as_ref()
                    .and_then(|value| value.get("route"))
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("canary");
                push_source(&mut map, BlockEvidenceClass::CanaryRoute, source);
            }
            "signal-exchange" => {
                let source = detail
                    .as_ref()
                    .and_then(|value| value.get("kind"))
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("indicator");
                push_source(&mut map, BlockEvidenceClass::ImportedSignal, source);
            }
            crate::source_context::SOURCE_CONTEXT_ANALYZER_ID => {
                if source_flow_present(detail.as_ref()) {
                    let source =
                        source_flow_detail(detail.as_ref()).unwrap_or_else(|| "flow".to_string());
                    push_source(&mut map, BlockEvidenceClass::SourceFlow, source);
                }
            }
            other
                if is_model_analyzer(other)
                    && *status == AnalysisStatus::Complete
                    && *risk_score > 0.0
                    && *confidence > 0.0 =>
            {
                push_source(&mut map, BlockEvidenceClass::ModelSignal, other);
            }
            _ => {}
        }
    }
    build_evidence(map)
}

/// Collects evidence classes from the evidence stored next to a detection.
/// This is the read-only view used by triage, cards and status.
pub fn collect_evidence_from_stored(
    evidence: &[Evidence],
    matched_rule_ids: &[String],
) -> Vec<BlockEvidence> {
    let mut map: BTreeMap<BlockEvidenceClass, Vec<String>> = BTreeMap::new();
    for rule_id in matched_rule_ids {
        push_source(
            &mut map,
            BlockEvidenceClass::DeterministicRule,
            rule_id.clone(),
        );
    }
    for item in evidence {
        let origin = item.origin.as_str();
        let detail = item.detail.to_ascii_lowercase();
        if let Some(rule_id) = origin.strip_prefix("rule:") {
            push_source(
                &mut map,
                BlockEvidenceClass::DeterministicRule,
                rule_id.to_string(),
            );
        } else if origin == "circuit-breaker:chain" {
            if FULL_CHAIN.iter().all(|stage| detail.contains(stage)) {
                push_source(
                    &mut map,
                    BlockEvidenceClass::CircuitChain,
                    origin.to_string(),
                );
            }
        } else if origin.starts_with("source-canary") {
            push_source(
                &mut map,
                BlockEvidenceClass::CanaryRoute,
                origin.to_string(),
            );
        } else if origin.starts_with("signal-exchange") {
            push_source(
                &mut map,
                BlockEvidenceClass::ImportedSignal,
                origin.to_string(),
            );
        } else if origin == "source-context:flow" {
            push_source(&mut map, BlockEvidenceClass::SourceFlow, origin.to_string());
        } else if origin.starts_with("ai-") {
            push_source(
                &mut map,
                BlockEvidenceClass::ModelSignal,
                origin.to_string(),
            );
        }
    }
    build_evidence(map)
}

fn evidence_names(evidence: &[BlockEvidence]) -> Vec<String> {
    evidence
        .iter()
        .map(|item| item.class.as_str().to_string())
        .collect()
}

/// Evaluates the gate against a base policy outcome.
pub fn evaluate_block_gate(
    config: Option<&BlockGatePolicy>,
    outcome: &PolicyOutcome,
    assessment: &RiskAssessment,
    matched_rule_ids: &[String],
) -> BlockGateReport {
    let defaults = BlockGatePolicy::default();
    let effective = config.unwrap_or(&defaults);
    let configured = config.is_some();
    let enabled = configured && effective.enabled;
    let evidence = collect_evidence_from_assessment(assessment, matched_rule_ids);
    let classes = evidence_names(&evidence);
    let independent_classes = evidence.len();
    let deterministic_anchor = evidence.iter().any(|item| item.anchor);

    let mut reasons = Vec::new();
    let mut promotable = true;
    if !configured {
        reasons.push("block gate is not configured; default policy keeps model/context/signal evidence at hold".to_string());
        promotable = false;
    } else if !enabled {
        reasons.push("block gate is configured but disabled in policy".to_string());
        promotable = false;
    }
    if outcome.analysis_failure {
        reasons.push("analysis failure cannot be promoted to block".to_string());
        promotable = false;
    }
    if outcome.decision != PolicyDecision::Hold {
        reasons.push(format!(
            "base decision is {}; only hold can be promoted",
            outcome.decision.as_str()
        ));
        promotable = false;
    }
    if let Some(cap) = outcome.applied_max_decision {
        if cap < PolicyDecision::Block {
            reasons.push(format!(
                "policy ceiling {} does not allow block for this event",
                cap.as_str()
            ));
            promotable = false;
        }
    }

    let evidence_ok = independent_classes >= usize::from(effective.min_evidence);
    let anchor_ok = deterministic_anchor;
    let risk_ok = assessment.risk_score >= effective.min_risk;
    let confidence_ok = assessment.confidence >= effective.min_confidence;
    reasons.push(format!(
        "evidence {}/{} classes [{}]; required >= {} with a deterministic anchor (present: {})",
        independent_classes,
        effective.min_evidence,
        if classes.is_empty() {
            "none".to_string()
        } else {
            classes.join(", ")
        },
        effective.min_evidence,
        deterministic_anchor
    ));
    if !evidence_ok {
        promotable = false;
    }
    if !anchor_ok {
        reasons
            .push("no deterministic anchor (rule, complete 4-stage chain or canary)".to_string());
        promotable = false;
    }
    reasons.push(format!(
        "risk {:.1} (floor {:.1}); confidence {:.2} (floor {:.2})",
        assessment.risk_score, effective.min_risk, assessment.confidence, effective.min_confidence
    ));
    if !risk_ok {
        promotable = false;
    }
    if !confidence_ok {
        promotable = false;
    }
    if !evidence_ok || !anchor_ok || !risk_ok || !confidence_ok {
        reasons.push("block-gate thresholds not met; decision remains hold".to_string());
    }

    let promoted = promotable;
    if promoted {
        reasons.push(format!(
            "promoted hold to block: {} independent evidence classes [{}] with deterministic anchor",
            independent_classes,
            classes.join(", ")
        ));
    } else if promotable {
        // Unreachable today; kept explicit so future changes cannot promote by
        // falling through.
        reasons.push("gate declined promotion".to_string());
    }

    BlockGateReport {
        configured,
        enabled,
        promoted,
        decision_before: outcome.decision,
        decision_after: if promoted {
            PolicyDecision::Block
        } else {
            outcome.decision
        },
        evidence_classes: classes,
        evidence,
        independent_classes,
        required_classes: effective.min_evidence,
        deterministic_anchor,
        risk_score: assessment.risk_score,
        confidence: assessment.confidence,
        min_risk: effective.min_risk,
        min_confidence: effective.min_confidence,
        reasons,
    }
}

/// Promoted reason text appended to the policy outcome.
pub fn promoted_reason(report: &BlockGateReport, base_reason: &str) -> String {
    format!(
        "{base_reason}; {BLOCK_GATE_MARKER} explicit policy gate promoted hold to block with {} independent evidence classes [{}] and a deterministic anchor; release requires an approved policy change or explicit review action",
        report.independent_classes,
        report.evidence_classes.join(", ")
    )
}

/// Read-only readiness for a stored detection under the current policy.
pub fn readiness_from_stored(
    policy: &Policy,
    decision: PolicyDecision,
    risk_score: f32,
    confidence: f32,
    evidence: &[Evidence],
    matched_rule_ids: &[String],
) -> BlockReadiness {
    let defaults = BlockGatePolicy::default();
    let config = policy.block_gate.as_ref().unwrap_or(&defaults);
    let classes = collect_evidence_from_stored(evidence, matched_rule_ids);
    let evidence_classes = evidence_names(&classes);
    let deterministic_anchor = classes.iter().any(|item| item.anchor);
    let independent_classes = classes.len();
    let risk_meets_floor = risk_score >= config.min_risk;
    let confidence_meets_floor = confidence >= config.min_confidence;
    let evidence_ok =
        independent_classes >= usize::from(config.min_evidence) && deterministic_anchor;
    let eligible = decision == PolicyDecision::Hold
        && evidence_ok
        && risk_meets_floor
        && confidence_meets_floor;
    let note = if decision != PolicyDecision::Hold {
        "gate readiness is reported only for stored hold decisions".to_string()
    } else if eligible {
        if config.enabled {
            "store meets block-gate criteria; if it remained hold, check policy ceilings or retry after configuration changes"
                .to_string()
        } else {
            "store meets block-gate criteria; enable the gate with two-account approval to promote future matches"
                .to_string()
        }
    } else if evidence_classes.is_empty() {
        "no independent evidence class is present".to_string()
    } else {
        format!(
            "needs >= {} independent classes with a deterministic anchor, risk >= {:.1} and confidence >= {:.2}",
            config.min_evidence, config.min_risk, config.min_confidence
        )
    };
    BlockReadiness {
        eligible,
        evidence_classes,
        independent_classes,
        deterministic_anchor,
        required_classes: config.min_evidence,
        risk_meets_floor,
        confidence_meets_floor,
        min_risk: config.min_risk,
        min_confidence: config.min_confidence,
        note,
    }
}

impl SecurityEngine {
    /// Current block-gate configuration and recent promoted decisions.
    pub fn block_gate_status(&self, limit: usize) -> Result<BlockGateStatus, EngineError> {
        let limit = limit.clamp(1, 500);
        let policy = self.policy_snapshot();
        let config = policy.block_gate.clone();
        let effective = config.clone().unwrap_or_default();
        let detections = self.storage().list_detections(limit)?;
        let mut recent_gate_blocks = Vec::new();
        for detection in detections {
            if detection.decision != PolicyDecision::Block
                || !detection.reason.contains(BLOCK_GATE_MARKER)
            {
                continue;
            }
            let explanation = self.storage().explain_decision(&detection.detection_id)?;
            let classes =
                collect_evidence_from_stored(&detection.evidence, &detection.matched_rule_ids);
            recent_gate_blocks.push(BlockGateBlockSummary {
                detection_id: detection.detection_id.clone(),
                decided_at: detection.decided_at,
                event_type: explanation.event.event_type.as_str().to_string(),
                risk_score: detection.risk_score,
                confidence: detection.confidence,
                matched_rule_ids: detection.matched_rule_ids.clone(),
                evidence_classes: evidence_names(&classes),
                reason: detection.reason.clone(),
            });
        }
        Ok(BlockGateStatus {
            generated_at: securitai_core::time::now_millis(),
            policy_id: policy.id.clone(),
            policy_version: policy.version,
            configured: config.is_some(),
            enabled: config.as_ref().is_some_and(|gate| gate.enabled),
            config: effective,
            recent_limit: limit,
            recent_gate_block_count: recent_gate_blocks.len(),
            recent_gate_blocks,
            evidence_classes: BlockEvidenceClass::ALL
                .iter()
                .map(|class| {
                    format!(
                        "{}{}",
                        class.as_str(),
                        if class.is_deterministic_anchor() { " (anchor)" } else { "" }
                    )
                })
                .collect(),
            limitations: vec![
                "disabled by default; enabling or disabling requires two distinct local accounts and the configured approval passphrase factor"
                    .to_string(),
                "a model, imported signal or source flow alone never satisfies the gate; at least one deterministic anchor is required"
                    .to_string(),
                "the gate changes the recorded and gateway policy decision; it does not add OS-level enforcement"
                    .to_string(),
                "dynamic evidence (canary, circuit, imported signal, source flow, model) is not reconstructed by offline replay, so replay reports those analyzers as differences"
                    .to_string(),
            ],
        })
    }

    /// Enables the block gate after two-account (+passphrase) approval. The
    /// policy version is incremented so the change is visible to replay and
    /// policy diffs.
    pub fn enable_block_gate_with_approval(
        &self,
        config: BlockGatePolicy,
        first: &str,
        second: &str,
        passphrase: Option<&str>,
    ) -> Result<BlockGatePolicy, EngineError> {
        let mut gate = config;
        gate.enabled = true;
        gate.validate()?;
        let mut policy = self.policy_snapshot();
        if gate.min_confidence < policy.thresholds.min_confidence_block {
            return Err(EngineError::Policy(
                securitai_policy::PolicyError::Invalid {
                    policy_id: policy.id.clone(),
                    message:
                        "block_gate.min_confidence must be at least thresholds.min_confidence_block"
                            .to_string(),
                },
            ));
        }
        policy.version = policy.version.saturating_add(1);
        policy.block_gate = Some(gate.clone());
        let policy_id = policy.id.clone();
        self.save_policy_with_approval_and_passphrase(policy, first, second, passphrase)?;
        self.storage().append_audit(
            "engine",
            "block_gate.enable",
            Some(&policy_id),
            "success",
            Some(&format!(
                "min_evidence={}; min_risk={:.1}; min_confidence={:.2}; approved_by={first}; second_approver={second}",
                gate.min_evidence, gate.min_risk, gate.min_confidence
            )),
        )?;
        Ok(gate)
    }

    /// Disables the block gate after two-account (+passphrase) approval and
    /// removes the policy block. Every existing install returns to hold-only
    /// model/context/signal behaviour.
    pub fn disable_block_gate_with_approval(
        &self,
        first: &str,
        second: &str,
        passphrase: Option<&str>,
    ) -> Result<(), EngineError> {
        let mut policy = self.policy_snapshot();
        if policy.block_gate.is_none() {
            return Ok(());
        }
        policy.version = policy.version.saturating_add(1);
        policy.block_gate = None;
        let policy_id = policy.id.clone();
        self.save_policy_with_approval_and_passphrase(policy, first, second, passphrase)?;
        self.storage().append_audit(
            "engine",
            "block_gate.disable",
            Some(&policy_id),
            "success",
            Some(&format!("approved_by={first}; second_approver={second}")),
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use securitai_core::Recommendation;
    use securitai_policy::PolicyThresholds;
    use serde_json::json;

    fn contribution(
        analyzer: &str,
        risk: f32,
        confidence: f32,
        detail: serde_json::Value,
    ) -> AnalyzerContribution {
        AnalyzerContribution {
            analyzer: analyzer.to_string(),
            risk_score: risk,
            confidence,
            weight: confidence,
            status: AnalysisStatus::Complete,
            error: None,
            detail: Some(detail),
        }
    }

    fn assessment(
        risk: f32,
        confidence: f32,
        contributions: Vec<AnalyzerContribution>,
    ) -> RiskAssessment {
        RiskAssessment {
            risk_score: risk,
            confidence,
            uncertainty: 1.0 - confidence,
            evidence: vec![],
            recommended_action: Recommendation::Review,
            analysis_source: contributions
                .iter()
                .map(|item| item.analyzer.clone())
                .collect::<Vec<_>>()
                .join("+"),
            status: AnalysisStatus::Complete,
            contributions,
        }
    }

    fn outcome(decision: PolicyDecision, cap: Option<PolicyDecision>) -> PolicyOutcome {
        PolicyOutcome {
            decision,
            reason: "risk 70.0 in the review band".to_string(),
            analysis_failure: false,
            advanced_applied: false,
            advanced_ignored: false,
            thresholds: PolicyThresholds::default(),
            matched_rule_ids: vec![],
            applied_max_decision: cap,
        }
    }

    fn enabled_gate(min_evidence: u8) -> BlockGatePolicy {
        BlockGatePolicy {
            enabled: true,
            min_evidence,
            min_risk: 60.0,
            min_confidence: 0.70,
        }
    }

    #[test]
    fn rule_plus_model_promotes_hold_to_block() {
        let assessment = assessment(
            72.0,
            0.82,
            vec![contribution(
                "ai-zeroday",
                62.0,
                0.82,
                json!({"prediction": "attack"}),
            )],
        );
        let outcome = outcome(PolicyDecision::Hold, None);
        let rules = vec!["local.review".to_string()];
        let report = evaluate_block_gate(Some(&enabled_gate(2)), &outcome, &assessment, &rules);
        assert!(report.promoted, "{:?}", report.reasons);
        assert!(report.promoted_here());
        assert_eq!(report.decision_after, PolicyDecision::Block);
        assert_eq!(report.independent_classes, 2);
        assert!(report.deterministic_anchor);
        assert!(report
            .evidence_classes
            .contains(&"deterministic_rule".to_string()));
        assert!(report
            .evidence_classes
            .contains(&"model_signal".to_string()));
        assert!(promoted_reason(&report, "base").contains(BLOCK_GATE_MARKER));
    }

    #[test]
    fn a_model_or_flow_alone_never_promotes() {
        let model_only = assessment(
            72.0,
            0.82,
            vec![contribution("ai-http-semantic", 62.0, 0.82, json!({}))],
        );
        let report = evaluate_block_gate(
            Some(&enabled_gate(2)),
            &outcome(PolicyDecision::Hold, None),
            &model_only,
            &[],
        );
        assert!(!report.promoted);
        assert_eq!(report.decision_after, PolicyDecision::Hold);
        assert!(!report.deterministic_anchor);

        let flow_only = assessment(
            72.0,
            0.85,
            vec![contribution(
                "source-context",
                50.0,
                0.85,
                json!({"flow": {"route": "/api/search", "sink": "sql", "variable": "q"}}),
            )],
        );
        let report = evaluate_block_gate(
            Some(&enabled_gate(2)),
            &outcome(PolicyDecision::Hold, None),
            &flow_only,
            &[],
        );
        assert!(!report.promoted);
        assert_eq!(report.evidence_classes, vec!["source_flow"]);
    }

    #[test]
    fn single_deterministic_anchor_is_not_enough() {
        let assessment = assessment(72.0, 0.82, vec![]);
        let report = evaluate_block_gate(
            Some(&enabled_gate(2)),
            &outcome(PolicyDecision::Hold, None),
            &assessment,
            &["local.review".to_string()],
        );
        assert!(!report.promoted);
        assert_eq!(report.independent_classes, 1);
        assert!(report.deterministic_anchor);
    }

    #[test]
    fn two_non_anchor_classes_are_not_enough() {
        let assessment = assessment(
            72.0,
            0.85,
            vec![
                contribution(
                    "signal-exchange",
                    58.0,
                    0.75,
                    json!({"kind": "http_payload"}),
                ),
                contribution("ai-zeroday", 62.0, 0.82, json!({"prediction": "attack"})),
            ],
        );
        let report = evaluate_block_gate(
            Some(&enabled_gate(2)),
            &outcome(PolicyDecision::Hold, None),
            &assessment,
            &[],
        );
        assert!(!report.promoted, "two corroborators still need an anchor");
        assert_eq!(report.independent_classes, 2);
        assert!(!report.deterministic_anchor);
    }

    #[test]
    fn full_circuit_chain_or_canary_can_be_the_anchor() {
        let full_chain = assessment(
            70.0,
            0.80,
            vec![
                contribution(
                    "circuit-breaker",
                    62.0,
                    0.72,
                    json!({"stages": ["download", "execute", "persist", "exfil"], "context_key": "ctx:a"}),
                ),
                contribution("signal-exchange", 58.0, 0.75, json!({"kind": "file_hash"})),
            ],
        );
        let report = evaluate_block_gate(
            Some(&enabled_gate(2)),
            &outcome(PolicyDecision::Hold, None),
            &full_chain,
            &[],
        );
        assert!(report.promoted, "{:?}", report.reasons);
        assert!(report.deterministic_anchor);

        let partial_chain = assessment(
            70.0,
            0.80,
            vec![
                contribution(
                    "circuit-breaker",
                    62.0,
                    0.72,
                    json!({"stages": ["download", "execute"], "context_key": "ctx:a"}),
                ),
                contribution("signal-exchange", 58.0, 0.75, json!({"kind": "file_hash"})),
            ],
        );
        let report = evaluate_block_gate(
            Some(&enabled_gate(2)),
            &outcome(PolicyDecision::Hold, None),
            &partial_chain,
            &[],
        );
        assert!(!report.promoted, "a two-stage chain stays hold-only");

        let canary = assessment(
            70.0,
            0.80,
            vec![
                contribution("source-canary", 61.0, 0.78, json!({"route": "/search"})),
                contribution(
                    "source-context",
                    50.0,
                    0.85,
                    json!({"flow": {"route": "/search", "sink": "sql", "variable": "q"}}),
                ),
            ],
        );
        let report = evaluate_block_gate(
            Some(&enabled_gate(2)),
            &outcome(PolicyDecision::Hold, None),
            &canary,
            &[],
        );
        assert!(report.promoted, "{:?}", report.reasons);
        assert!(report
            .evidence_classes
            .contains(&"canary_route".to_string()));
        assert!(report.evidence_classes.contains(&"source_flow".to_string()));
    }

    #[test]
    fn disabled_gate_thresholds_and_ceiling_block_promotion() {
        let assessment = assessment(
            72.0,
            0.82,
            vec![contribution(
                "ai-zeroday",
                62.0,
                0.82,
                json!({"prediction": "attack"}),
            )],
        );
        let rules = vec!["local.review".to_string()];
        let hold = outcome(PolicyDecision::Hold, None);

        let mut disabled = enabled_gate(2);
        disabled.enabled = false;
        assert!(!evaluate_block_gate(Some(&disabled), &hold, &assessment, &rules).promoted);
        assert!(!evaluate_block_gate(None, &hold, &assessment, &rules).promoted);

        let high_floor = BlockGatePolicy {
            enabled: true,
            min_evidence: 2,
            min_risk: 75.0,
            min_confidence: 0.70,
        };
        assert!(!evaluate_block_gate(Some(&high_floor), &hold, &assessment, &rules).promoted);

        let capped = outcome(PolicyDecision::Hold, Some(PolicyDecision::Hold));
        assert!(
            !evaluate_block_gate(Some(&enabled_gate(2)), &capped, &assessment, &rules).promoted
        );

        let already_block = outcome(PolicyDecision::Block, None);
        let report =
            evaluate_block_gate(Some(&enabled_gate(2)), &already_block, &assessment, &rules);
        assert!(!report.promoted);
        assert_eq!(report.decision_after, PolicyDecision::Block);
    }

    #[test]
    fn stored_evidence_reconstructs_classes_and_flow_origin() {
        let evidence = vec![
            Evidence::new("rule:local.review", "matched", 0.8),
            Evidence::new(
                "circuit-breaker:chain",
                "behaviour chain reached stage 'exfil' after [download -> execute -> persist -> exfil] within 15 minutes; hold for review",
                0.72,
            ),
            Evidence::new("source-context:flow", "/api/search:q->sql", 0.85),
            Evidence::new("source-canary:route", "canary", 0.78),
            Evidence::new("signal-exchange:indicator", "imported signal", 0.75),
            Evidence::new("ai-zeroday:stage", "model", 0.82),
        ];
        let classes = collect_evidence_from_stored(&evidence, &["local.review".to_string()]);
        let names: Vec<String> = classes
            .iter()
            .map(|item| item.class.as_str().to_string())
            .collect();
        assert_eq!(names.len(), 6);
        assert!(names.contains(&"circuit_chain".to_string()));
        assert!(names.contains(&"source_flow".to_string()));
        assert!(names.contains(&"model_signal".to_string()));

        let partial = vec![Evidence::new(
            "circuit-breaker:chain",
            "behaviour chain reached stage 'execute' after [download -> execute] within 15 minutes; hold for review",
            0.72,
        )];
        let classes = collect_evidence_from_stored(&partial, &[]);
        assert!(
            classes.is_empty(),
            "a two-stage chain is not block evidence"
        );
    }

    #[test]
    fn readiness_matches_gate_criteria_without_mutating_policy() {
        let policy = Policy::free_default();
        let evidence = vec![
            Evidence::new("rule:local.review", "matched", 0.8),
            Evidence::new("ai-zeroday:stage", "model", 0.82),
        ];
        let ready = readiness_from_stored(
            &policy,
            PolicyDecision::Hold,
            72.0,
            0.82,
            &evidence,
            &["local.review".to_string()],
        );
        assert!(ready.eligible);
        assert!(ready.deterministic_anchor);
        assert!(ready.risk_meets_floor);
        assert!(ready.confidence_meets_floor);

        let low = readiness_from_stored(
            &policy,
            PolicyDecision::Hold,
            45.0,
            0.55,
            &evidence,
            &["local.review".to_string()],
        );
        assert!(!low.eligible);
        assert!(!low.risk_meets_floor);
        assert!(!low.confidence_meets_floor);

        let blocked = readiness_from_stored(
            &policy,
            PolicyDecision::Block,
            72.0,
            0.82,
            &evidence,
            &["local.review".to_string()],
        );
        assert!(!blocked.eligible);
    }
}
