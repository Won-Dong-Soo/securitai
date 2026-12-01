//! Risk aggregation.
//!
//! ## Formula (documented on purpose)
//!
//! For each applicable, positive-reliability analyser `i` with output score `s_i`, self-reported
//! confidence `c_i`, uncertainty `u_i` and reliability `w_i`:
//!
//! ```text
//! base   = max_i ( s_i * w_i )
//! bonus  = min(max_bonus, corroboration_bonus * #(s_j >= min_score, j != argmax))
//! risk   = clamp(base + bonus, 0, 100)
//! conf   = ( Σ c_i * w_i / Σ w_i ) * event_type_weight(event) * (1 - 0.30 * failure_ratio)
//! uncert = clamp(max(1 - conf, Σ u_i * w_i / Σ w_i), 0, 1)
//! ```
//!
//! Why not an average: averaging lets a confident benign signal cancel a
//! critical one (`84` from SQL injection plus `0` from a second analyser would
//! become `42`, i.e. "allow and log"). Taking the strongest signal preserves
//! the critical finding, and corroboration from independent analysers raises it
//! further, bounded so two weak signals cannot fabricate a block on their own.
//! A failed analyser never lowers the score; it only reduces confidence, which
//! the policy engine treats as grounds for review.
//!
//! The event-type weight deliberately scales **confidence, not the score**: a
//! weaker observation channel must not be able to dilute hard evidence into
//! "allow", it should simply be trusted less before a block is issued. Remote
//! channels (DNS, network) therefore need more corroboration to reach the same
//! confidence as local file/process evidence.

use crate::analyzer::{AnalysisInput, AnalyzerOutput, RiskAnalyzer};
use securitai_core::{EventType, Evidence, Recommendation, SecurityEvent};
use securitai_rules::RuleEvaluation;
use serde::Serialize;

/// Per-event-type weight: how much a signal about this event type is trusted.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct EventTypeWeights {
    pub file: f32,
    pub process: f32,
    pub http: f32,
    pub network: f32,
    pub dns: f32,
    pub behavior: f32,
}

impl Default for EventTypeWeights {
    fn default() -> Self {
        // Local file/process evidence is deterministic and high-signal. Remote
        // observations carry more false-positive risk, so they weigh less until
        // a second analyser corroborates them.
        Self {
            file: 1.0,
            process: 1.0,
            http: 0.95,
            network: 0.85,
            dns: 0.75,
            behavior: 1.0,
        }
    }
}

impl EventTypeWeights {
    pub fn for_event(&self, event_type: EventType) -> f32 {
        let weight = if event_type.is_file() {
            self.file
        } else if event_type.is_process() {
            self.process
        } else if event_type.is_http() {
            self.http
        } else if event_type == EventType::DnsQuery {
            self.dns
        } else if event_type.is_network() {
            self.network
        } else {
            self.behavior
        };
        weight.clamp(0.0, 1.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct RiskConfig {
    pub event_type_weights: EventTypeWeights,
    /// Added to the score per corroborating analyser.
    pub corroboration_bonus: f32,
    pub max_corroboration_bonus: f32,
    /// An analyser only corroborates when its own score is at least this.
    pub corroboration_min_score: f32,
}

impl Default for RiskConfig {
    fn default() -> Self {
        Self {
            event_type_weights: EventTypeWeights::default(),
            corroboration_bonus: 4.0,
            max_corroboration_bonus: 12.0,
            corroboration_min_score: 40.0,
        }
    }
}

/// Coarse state of the analysis, used by the policy engine to pick a fallback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AnalysisStatus {
    Complete,
    Partial,
    Failed,
}

impl AnalysisStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            AnalysisStatus::Complete => "complete",
            AnalysisStatus::Partial => "partial",
            AnalysisStatus::Failed => "failed",
        }
    }
}

/// Per-analyser record kept for auditing and diagnostics.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AnalyzerContribution {
    pub analyzer: String,
    pub risk_score: f32,
    pub confidence: f32,
    pub weight: f32,
    pub status: AnalysisStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Analyser-specific payload (model label, OOD flag, inference time).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<serde_json::Value>,
}

/// The unified analysis result consumed by the policy engine.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RiskAssessment {
    pub risk_score: f32,
    pub confidence: f32,
    pub uncertainty: f32,
    pub evidence: Vec<Evidence>,
    pub recommended_action: Recommendation,
    pub analysis_source: String,
    pub status: AnalysisStatus,
    pub contributions: Vec<AnalyzerContribution>,
}

impl RiskAssessment {
    /// Assessment used when no analyser could run at all.
    pub fn unavailable(reason: &str) -> Self {
        Self {
            risk_score: 0.0,
            confidence: 0.0,
            uncertainty: 1.0,
            evidence: vec![],
            recommended_action: Recommendation::Review,
            analysis_source: "none".to_string(),
            status: AnalysisStatus::Failed,
            contributions: vec![AnalyzerContribution {
                analyzer: "engine".to_string(),
                risk_score: 0.0,
                confidence: 0.0,
                weight: 0.0,
                status: AnalysisStatus::Failed,
                error: Some(reason.to_string()),
                detail: None,
            }],
        }
    }
}

struct Scored {
    id: &'static str,
    reliability: f32,
    output: AnalyzerOutput,
}

/// Runs every configured analyser and aggregates their outputs.
pub struct RiskEngine {
    analyzers: Vec<Box<dyn RiskAnalyzer>>,
    config: RiskConfig,
}

impl RiskEngine {
    pub fn new(analyzers: Vec<Box<dyn RiskAnalyzer>>) -> Self {
        Self {
            analyzers,
            config: RiskConfig::default(),
        }
    }

    /// Engine with only the deterministic rule analyser (Free tier).
    pub fn rules_only() -> Self {
        Self::new(vec![Box::new(crate::rule_analyzer::RuleAnalyzer::new())])
    }

    pub fn with_config(mut self, config: RiskConfig) -> Self {
        self.config = config;
        self
    }

    pub fn config(&self) -> &RiskConfig {
        &self.config
    }

    pub fn analyzer_ids(&self) -> Vec<&'static str> {
        self.analyzers.iter().map(|analyzer| analyzer.id()).collect()
    }

    /// Replaces the analyser list (used when a Premium model is (un)loaded).
    pub fn set_analyzers(&mut self, analyzers: Vec<Box<dyn RiskAnalyzer>>) {
        self.analyzers = analyzers;
    }

    pub fn analyze(&self, event: &SecurityEvent, rules: &RuleEvaluation) -> RiskAssessment {
        if self.analyzers.is_empty() {
            return RiskAssessment::unavailable("no analyzer configured");
        }

        let input = AnalysisInput { event, rules };
        let event_weight = self.config.event_type_weights.for_event(event.event_type);
        let mut contributions = Vec::new();
        let mut scored: Vec<Scored> = Vec::new();
        let mut attempted = 0u32;
        let mut failed = 0u32;
        let mut any_failed = false;

        for analyzer in &self.analyzers {
            let id = analyzer.id();
            let reliability = analyzer.reliability().clamp(0.0, 1.0);
            let decision_relevant = reliability > 0.0;

            if !analyzer.is_available() {
                any_failed = true;
                if decision_relevant {
                    attempted += 1;
                    failed += 1;
                }
                contributions.push(AnalyzerContribution {
                    analyzer: id.to_string(),
                    risk_score: 0.0,
                    confidence: 0.0,
                    weight: 0.0,
                    status: AnalysisStatus::Failed,
                    error: Some("analyzer unavailable".to_string()),
                    detail: None,
                });
                continue;
            }

            match analyzer.analyze(&input) {
                Ok(output) => {
                    let contributes_to_decision = output.applicable && decision_relevant;
                    if contributes_to_decision {
                        attempted += 1;
                    }
                    contributions.push(AnalyzerContribution {
                        analyzer: id.to_string(),
                        risk_score: round1(output.risk_score),
                        confidence: round3(output.confidence),
                        weight: round3(if contributes_to_decision {
                            reliability
                        } else {
                            0.0
                        }),
                        status: AnalysisStatus::Complete,
                        error: None,
                        detail: output.detail.clone(),
                    });
                    if contributes_to_decision {
                        scored.push(Scored {
                            id,
                            reliability,
                            output,
                        });
                    }
                }
                Err(error) => {
                    any_failed = true;
                    if decision_relevant {
                        attempted += 1;
                        failed += 1;
                    }
                    contributions.push(AnalyzerContribution {
                        analyzer: id.to_string(),
                        risk_score: 0.0,
                        confidence: 0.0,
                        weight: 0.0,
                        status: AnalysisStatus::Failed,
                        error: Some(error.to_string()),
                        detail: None,
                    });
                }
            }
        }

        if scored.is_empty() {
            let mut assessment = RiskAssessment::unavailable("all analyzers failed");
            assessment.contributions = contributions;
            return assessment;
        }

        let mut base = 0.0f32;
        let mut best_index = 0usize;
        for (index, entry) in scored.iter().enumerate() {
            let effective = entry.output.risk_score * entry.reliability;
            if effective > base {
                base = effective;
                best_index = index;
            }
        }

        let corroborating = scored
            .iter()
            .enumerate()
            .filter(|(index, entry)| {
                *index != best_index && entry.output.risk_score >= self.config.corroboration_min_score
            })
            .count() as f32;
        let bonus = (self.config.corroboration_bonus * corroborating)
            .min(self.config.max_corroboration_bonus);
        let risk_score = (base + bonus).clamp(0.0, 100.0);

        let weight_sum: f32 = scored.iter().map(|entry| entry.reliability).sum();
        let weighted_confidence: f32 = scored
            .iter()
            .map(|entry| entry.output.confidence.clamp(0.0, 1.0) * entry.reliability)
            .sum::<f32>()
            / weight_sum;
        let failure_ratio = failed as f32 / attempted.max(1) as f32;
        let confidence = (weighted_confidence * event_weight * (1.0 - 0.30 * failure_ratio))
            .clamp(0.0, 1.0);

        let weighted_uncertainty: f32 = scored
            .iter()
            .map(|entry| entry.output.uncertainty.clamp(0.0, 1.0) * entry.reliability)
            .sum::<f32>()
            / weight_sum;
        let uncertainty = (1.0 - confidence).max(weighted_uncertainty).clamp(0.0, 1.0);

        let status = if any_failed {
            AnalysisStatus::Partial
        } else {
            AnalysisStatus::Complete
        };

        let mut evidence: Vec<Evidence> = scored
            .iter()
            .flat_map(|entry| entry.output.evidence.clone())
            .collect();
        evidence.sort_by(|left, right| {
            right
                .weight
                .partial_cmp(&left.weight)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| left.origin.cmp(&right.origin))
        });
        evidence.dedup_by(|left, right| left.origin == right.origin && left.detail == right.detail);

        let recommended_action = scored[best_index]
            .output
            .recommendation
            .unwrap_or_else(|| recommendation_for(risk_score));

        RiskAssessment {
            risk_score: round1(risk_score),
            confidence: round3(confidence),
            uncertainty: round3(uncertainty),
            evidence,
            recommended_action,
            analysis_source: scored
                .iter()
                .map(|entry| entry.id)
                .collect::<Vec<_>>()
                .join("+"),
            status,
            contributions,
        }
    }
}

fn recommendation_for(risk_score: f32) -> Recommendation {
    if risk_score >= 80.0 {
        Recommendation::Block
    } else if risk_score >= 45.0 {
        Recommendation::Review
    } else {
        Recommendation::Allow
    }
}

fn round1(value: f32) -> f32 {
    (value * 10.0).round() / 10.0
}

fn round3(value: f32) -> f32 {
    (value * 1_000.0).round() / 1_000.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::AnalyzerError;
    use securitai_core::{EventSource, EventType, SecurityEvent};

    struct Stub {
        id: &'static str,
        reliability: f32,
        available: bool,
        result: Result<AnalyzerOutput, AnalyzerError>,
    }

    impl RiskAnalyzer for Stub {
        fn id(&self) -> &'static str {
            self.id
        }

        fn reliability(&self) -> f32 {
            self.reliability
        }

        fn is_available(&self) -> bool {
            self.available
        }

        fn analyze(&self, _input: &AnalysisInput<'_>) -> Result<AnalyzerOutput, AnalyzerError> {
            self.result.clone()
        }
    }

    fn ok(id: &'static str, score: f32) -> Box<dyn RiskAnalyzer> {
        Box::new(Stub {
            id,
            reliability: 1.0,
            available: true,
            result: Ok(AnalyzerOutput::new(score, 0.8, 0.2)
                .with_recommendation(if score >= 80.0 {
                    Recommendation::Block
                } else {
                    Recommendation::Allow
                })),
        })
    }

    fn event(event_type: EventType) -> SecurityEvent {
        let mut event = SecurityEvent::new(EventSource::Endpoint, event_type);
        if event_type.is_http() {
            event = event
                .with_feature("method", "GET")
                .with_feature("url", "https://example.test/");
        }
        event
    }

    #[test]
    fn strongest_signal_is_not_averaged_away() {
        let engine = RiskEngine::new(vec![ok("rules", 84.0), ok("weak", 0.0)]);
        let assessment = engine.analyze(
            &event(EventType::HttpRequest),
            &RuleEvaluation::default(),
        );
        assert!(
            assessment.risk_score > 79.0,
            "an average would have produced 42, got {}",
            assessment.risk_score
        );
    }

    #[test]
    fn non_applicable_and_zero_reliability_analyzers_do_not_change_decisions() {
        let event = event(EventType::HttpRequest);
        let rules = RuleEvaluation::default();
        let baseline = RiskEngine::new(vec![ok("rules", 84.0)]).analyze(&event, &rules);
        let not_applicable = Box::new(Stub {
            id: "no-input",
            reliability: 1.0,
            available: true,
            result: Ok(AnalyzerOutput::new(100.0, 0.0, 1.0)
                .with_detail(serde_json::json!({"applicable": false}))
                .not_applicable()),
        });
        let record_only = Box::new(Stub {
            id: "record-only",
            reliability: 0.0,
            available: true,
            result: Ok(AnalyzerOutput::new(100.0, 0.0, 1.0)),
        });
        let assessment = RiskEngine::new(vec![ok("rules", 84.0), not_applicable, record_only])
            .analyze(&event, &rules);

        assert_eq!(assessment.risk_score, baseline.risk_score);
        assert_eq!(assessment.confidence, baseline.confidence);
        assert_eq!(assessment.uncertainty, baseline.uncertainty);
        assert_eq!(assessment.analysis_source, baseline.analysis_source);
        assert_eq!(assessment.status, AnalysisStatus::Complete);
        for id in ["no-input", "record-only"] {
            let contribution = assessment
                .contributions
                .iter()
                .find(|contribution| contribution.analyzer == id)
                .unwrap();
            assert_eq!(contribution.weight, 0.0);
        }
    }

    #[test]
    fn corroboration_adds_a_bounded_bonus() {
        let single = RiskEngine::new(vec![ok("a", 50.0)]);
        let double = RiskEngine::new(vec![ok("a", 50.0), ok("b", 50.0)]);
        let third = RiskEngine::new(vec![ok("a", 50.0), ok("b", 50.0), ok("c", 50.0)]);

        let one = single
            .analyze(&event(EventType::FileCreated), &RuleEvaluation::default())
            .risk_score;
        let two = double
            .analyze(&event(EventType::FileCreated), &RuleEvaluation::default())
            .risk_score;
        let three = third
            .analyze(&event(EventType::FileCreated), &RuleEvaluation::default())
            .risk_score;
        assert!(two > one);
        assert!(three >= two);
        assert!(three - one <= 12.0);
        assert!(one < 100.0);
    }

    #[test]
    fn failed_analyzer_raises_uncertainty_and_marks_partial() {
        let failing = || -> Box<dyn RiskAnalyzer> {
            Box::new(Stub {
                id: "broken",
                reliability: 1.0,
                available: true,
                result: Err(AnalyzerError::new("broken", "inference failed")),
            })
        };
        let engine = RiskEngine::new(vec![ok("rules", 0.0), failing()]);
        let assessment = engine.analyze(
            &event(EventType::FileCreated),
            &RuleEvaluation::default(),
        );
        assert_eq!(assessment.status, AnalysisStatus::Partial);
        assert!(assessment.uncertainty > 0.2);
        assert!(assessment
            .contributions
            .iter()
            .any(|entry| entry.analyzer == "broken" && entry.status == AnalysisStatus::Failed));
    }

    #[test]
    fn unavailable_analyzer_is_reported_without_failing_the_engine() {
        let engine = RiskEngine::new(vec![
            ok("rules", 30.0),
            Box::new(Stub {
                id: "ai-local",
                reliability: 0.9,
                available: false,
                result: Ok(AnalyzerOutput::new(90.0, 0.9, 0.1)),
            }),
        ]);
        let assessment = engine.analyze(
            &event(EventType::FileCreated),
            &RuleEvaluation::default(),
        );
        assert_eq!(assessment.status, AnalysisStatus::Partial);
        assert!(assessment.risk_score < 40.0);
        assert!(assessment.analysis_source.contains("rules"));
        assert!(!assessment.analysis_source.contains("ai-local"));
    }

    #[test]
    fn all_analyzers_failing_yields_unavailable_assessment() {
        let engine = RiskEngine::new(vec![Box::new(Stub {
            id: "broken",
            reliability: 1.0,
            available: false,
            result: Err(AnalyzerError::new("broken", "no model")),
        })]);
        let assessment = engine.analyze(
            &event(EventType::FileCreated),
            &RuleEvaluation::default(),
        );
        assert_eq!(assessment.status, AnalysisStatus::Failed);
        assert_eq!(assessment.analysis_source, "none");
        assert_eq!(assessment.uncertainty, 1.0);
    }

    #[test]
    fn no_analyzer_configured_is_failed_not_allowed() {
        let engine = RiskEngine::new(vec![]);
        let assessment = engine.analyze(
            &event(EventType::ProcessExecution),
            &RuleEvaluation::default(),
        );
        assert_eq!(assessment.status, AnalysisStatus::Failed);
    }

    #[test]
    fn event_type_weight_reduces_remote_confidence_not_the_score() {
        let engine = RiskEngine::new(vec![ok("rules", 60.0)]);
        let local = engine.analyze(
            &event(EventType::FileCreated),
            &RuleEvaluation::default(),
        );
        let remote = engine.analyze(
            &event(EventType::DnsQuery),
            &RuleEvaluation::default(),
        );
        assert_eq!(local.risk_score, remote.risk_score, "evidence is not diluted");
        assert!(local.confidence > remote.confidence, "remote channels are trusted less");
        assert!(remote.uncertainty > local.uncertainty);
    }

    #[test]
    fn rules_only_engine_uses_the_rule_analyzer() {
        let engine = RiskEngine::rules_only();
        assert_eq!(engine.analyzer_ids(), vec!["rules"]);
    }
}
