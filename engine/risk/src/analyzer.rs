//! Analyser abstraction shared by static rules and future local AI models.

use securitai_core::{Evidence, Recommendation, SecurityEvent};
use securitai_rules::RuleEvaluation;
use serde::Serialize;

/// Everything an analyser may look at. Borrowed so analysis never clones large
/// payloads and cannot mutate engine state.
pub struct AnalysisInput<'a> {
    pub event: &'a SecurityEvent,
    pub rules: &'a RuleEvaluation,
}

/// Neutral output contract: the same shape the AI inference layer must return.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AnalyzerOutput {
    /// 0.0..=100.0
    pub risk_score: f32,
    /// 0.0..=1.0 self-reported confidence.
    pub confidence: f32,
    /// 0.0..=1.0 self-reported uncertainty.
    pub uncertainty: f32,
    pub evidence: Vec<Evidence>,
    pub recommendation: Option<Recommendation>,
    /// False when the event did not contain the input this analyzer requires.
    pub applicable: bool,
    /// Optional analyser-specific payload (model label, out-of-distribution
    /// flag, inference time). Kept opaque here so the risk crate stays free of
    /// model terminology, and carried into the stored contribution verbatim.
    pub detail: Option<serde_json::Value>,
}

impl AnalyzerOutput {
    pub fn new(risk_score: f32, confidence: f32, uncertainty: f32) -> Self {
        Self {
            risk_score: risk_score.clamp(0.0, 100.0),
            confidence: confidence.clamp(0.0, 1.0),
            uncertainty: uncertainty.clamp(0.0, 1.0),
            evidence: Vec::new(),
            recommendation: None,
            applicable: true,
            detail: None,
        }
    }

    pub fn not_applicable(mut self) -> Self {
        self.applicable = false;
        self
    }

    pub fn with_detail(mut self, detail: serde_json::Value) -> Self {
        self.detail = Some(detail);
        self
    }

    pub fn with_evidence(mut self, evidence: Vec<Evidence>) -> Self {
        self.evidence = evidence;
        self
    }

    pub fn with_recommendation(mut self, recommendation: Recommendation) -> Self {
        self.recommendation = Some(recommendation);
        self
    }
}

/// An analyser could not produce a result.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("analyzer '{analyzer}' failed: {message}")]
pub struct AnalyzerError {
    pub analyzer: String,
    pub message: String,
}

impl AnalyzerError {
    pub fn new(analyzer: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            analyzer: analyzer.into(),
            message: message.into(),
        }
    }
}

/// Contract every analyser implements.
///
/// Implementations must be side-effect free: no network, no filesystem writes,
/// no process spawning. A local AI provider will wrap an inference session
/// behind this same trait and report `is_available() == false` when no model is
/// loaded or the licence forbids AI analysis.
pub trait RiskAnalyzer: Send + Sync {
    /// Stable identifier recorded in `analysis_source`.
    fn id(&self) -> &'static str;

    /// 0.0..=1.0 trust in this analyser's output. Rules are deterministic, so a
    /// rule analyser can report 1.0; a model must report its measured
    /// reliability, never a guess.
    fn reliability(&self) -> f32 {
        1.0
    }

    /// False when the analyser cannot run at all (no model, expired licence).
    fn is_available(&self) -> bool {
        true
    }

    fn analyze(&self, input: &AnalysisInput<'_>) -> Result<AnalyzerOutput, AnalyzerError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_is_clamped() {
        let output = AnalyzerOutput::new(150.0, 1.9, -0.4);
        assert_eq!(output.risk_score, 100.0);
        assert_eq!(output.confidence, 1.0);
        assert_eq!(output.uncertainty, 0.0);
    }

    #[test]
    fn error_names_the_analyzer() {
        let error = AnalyzerError::new("ai-local", "model not loaded");
        assert_eq!(
            error.to_string(),
            "analyzer 'ai-local' failed: model not loaded"
        );
    }
}
