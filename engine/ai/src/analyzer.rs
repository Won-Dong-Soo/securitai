//! The HTTP classifier as a [`RiskAnalyzer`].
//!
//! Analysis is offline and side-effect free: the bundle is loaded once, every
//! call is pure arithmetic, and no event leaves the machine. The analyser
//! reports the model's own probability of "normal" as the risk signal and
//! trusts itself only as far as the bundle's recorded reliability, so a
//! model-only signal can never reach the block threshold on its own.

use crate::bundle::{Bundle, BundleError};
use crate::features::EventRow;
use crate::logistic::argmax;
use securitai_core::{EventType, Evidence, Recommendation, SecurityEvent};
use securitai_risk::{AnalysisInput, AnalyzerError, AnalyzerOutput, RiskAnalyzer};
use serde::Serialize;
use std::path::Path;
use std::sync::Arc;

/// Stable identifier recorded in `analysis_source`.
pub const ANALYZER_ID: &str = "ai-http-static";

#[derive(Debug, Clone)]
pub struct StaticModelAnalyzer {
    bundle: Arc<Bundle>,
}

impl StaticModelAnalyzer {
    pub fn load(dir: impl AsRef<Path>) -> Result<Self, BundleError> {
        Ok(Self::from_bundle(Bundle::load(dir)?))
    }

    pub fn from_bundle(bundle: Bundle) -> Self {
        Self {
            bundle: Arc::new(bundle),
        }
    }

    pub fn bundle(&self) -> &Bundle {
        &self.bundle
    }

    pub fn summary(&self) -> ModelSummary {
        let manifest = &self.bundle.manifest;
        ModelSummary {
            model_version: manifest.model_version.clone(),
            trained_at: manifest.trained_at.clone(),
            sklearn_version: manifest.sklearn_version.clone(),
            path: self.bundle.dir().display().to_string(),
            features: self.bundle.feature_width(),
            text_terms: self.bundle.text_terms(),
            classes: self.bundle.labels().len(),
            labels: self.bundle.labels().to_vec(),
            reliability: self.bundle.reliability(),
            artifacts: manifest.artifacts(),
        }
    }

    /// Scores one event. Non-HTTP events are not this model's business; callers
    /// should check [`crate::analyzer::applies_to`] first.
    pub fn score_event(&self, event: &SecurityEvent) -> ModelScore {
        self.score_row(&EventRow::from_event(event))
    }

    pub fn score_row(&self, row: &EventRow) -> ModelScore {
        let probabilities = self.bundle.probabilities(row);
        let predicted = argmax(&probabilities);
        let normal = self.bundle.normal_index();
        let normal_probability = probabilities.get(normal).copied().unwrap_or(0.0);
        let confidence = probabilities
            .iter()
            .copied()
            .fold(0.0f64, f64::max)
            .min(1.0);
        let labels = self.bundle.labels();
        ModelScore {
            predicted,
            label: labels
                .get(predicted)
                .cloned()
                .unwrap_or_else(|| format!("class {predicted}")),
            risk_score: (100.0 * (1.0 - normal_probability)) as f32,
            confidence: confidence as f32,
            normal_probability,
            probabilities: labels
                .iter()
                .cloned()
                .zip(probabilities)
                .map(|(label, probability)| ClassProbability { label, probability })
                .collect(),
        }
    }
}

impl RiskAnalyzer for StaticModelAnalyzer {
    fn id(&self) -> &'static str {
        ANALYZER_ID
    }

    fn reliability(&self) -> f32 {
        self.bundle.reliability()
    }

    fn analyze(&self, input: &AnalysisInput<'_>) -> Result<AnalyzerOutput, AnalyzerError> {
        if !applies_to(input.event) {
            // Not an HTTP request: contribute nothing rather than a made-up
            // score or dilute analyzers that do apply.
            return Ok(AnalyzerOutput::new(0.0, 0.0, 1.0).not_applicable());
        }
        let score = self.score_event(input.event);
        let evidence = vec![
            Evidence::new(
                format!("{ANALYZER_ID}:label"),
                format!(
                    "model predicted '{}' (p={:.3})",
                    score.label,
                    score.probabilities[score.predicted].probability
                ),
                score.confidence,
            ),
            Evidence::new(
                format!("{ANALYZER_ID}:normal"),
                format!(
                    "model normal-class probability {:.3} ({})",
                    score.normal_probability,
                    self.bundle.model_version()
                ),
                1.0 - score.confidence,
            ),
        ];
        let mut output = AnalyzerOutput::new(
            score.risk_score,
            score.confidence,
            (1.0 - score.confidence).clamp(0.0, 1.0),
        )
        .with_evidence(evidence);
        if score.risk_score >= 50.0 {
            output = output.with_recommendation(Recommendation::Review);
        }
        Ok(output)
    }
}

/// The classifier only sees HTTP request events; scoring file or process events
/// with it would be meaningless.
pub fn applies_to(event: &SecurityEvent) -> bool {
    matches!(event.event_type, EventType::HttpRequest | EventType::ApiRequest)
}

#[derive(Debug, Clone, Serialize)]
pub struct ClassProbability {
    pub label: String,
    pub probability: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ModelScore {
    pub predicted: usize,
    pub label: String,
    pub risk_score: f32,
    pub confidence: f32,
    pub normal_probability: f64,
    pub probabilities: Vec<ClassProbability>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ModelSummary {
    pub model_version: String,
    pub trained_at: Option<String>,
    pub sklearn_version: Option<String>,
    pub path: String,
    pub features: usize,
    pub text_terms: usize,
    pub classes: usize,
    pub labels: Vec<String>,
    pub reliability: f32,
    pub artifacts: Vec<(String, String)>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use securitai_core::{EventSource, SecurityEvent};

    #[test]
    fn the_model_only_claims_http_events() {
        let file = SecurityEvent::new(EventSource::Endpoint, EventType::FileCreated)
            .with_feature("path", "/tmp/x");
        assert!(!applies_to(&file));
        let dns = SecurityEvent::new(EventSource::Network, EventType::DnsQuery);
        assert!(!applies_to(&dns));
        assert!(applies_to(&SecurityEvent::new(
            EventSource::Web,
            EventType::HttpRequest
        )));
        assert!(applies_to(&SecurityEvent::new(
            EventSource::Web,
            EventType::ApiRequest
        )));
        assert_eq!(ANALYZER_ID, "ai-http-static");
    }
}
