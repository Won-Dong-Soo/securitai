//! Hybrid zero-day drift and disagreement sentinel.
//!
//! The embedded zero-day model has a sparse token branch and a dense structured
//! branch. When those branches disagree, or when the model starts producing
//! far more positives than usual, an operator needs to see that before trusting
//! a new pattern. The monitor keeps a bounded in-memory window of model
//! observations and never changes a decision.

use securitai_risk::RiskAssessment;
use serde::Serialize;
use std::collections::{BTreeMap, VecDeque};

const WINDOW: usize = 256;
const MIN_OBSERVATIONS: usize = 20;
const DISAGREEMENT_THRESHOLD: f64 = 0.35;
const WATCH_MEAN_DISAGREEMENT: f64 = 0.20;
const WATCH_DISAGREEMENT_RATE: f64 = 0.10;
const DRIFT_DISAGREEMENT_RATE: f64 = 0.35;

#[derive(Debug, Clone)]
struct Observation {
    disagreement: f64,
    positive: bool,
    stage: Option<String>,
    matched_features: u64,
    document_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DriftReport {
    /// `insufficient_data`, `stable`, `watch` or `drift`.
    pub status: String,
    pub observations: usize,
    pub window: usize,
    pub positives: usize,
    pub below_threshold: usize,
    pub disagreements: usize,
    pub disagreement_rate: f64,
    pub mean_disagreement: f64,
    pub max_disagreement: f64,
    pub mean_matched_features: f64,
    pub mean_document_bytes: f64,
    pub stages: BTreeMap<String, usize>,
    /// Operator guidance. The monitor never changes a threshold or model.
    pub recommendation: String,
    pub notes: Vec<String>,
}

#[derive(Debug)]
pub struct DriftMonitor {
    observations: VecDeque<Observation>,
}

impl Default for DriftMonitor {
    fn default() -> Self {
        Self::new()
    }
}

impl DriftMonitor {
    pub fn new() -> Self {
        Self {
            observations: VecDeque::with_capacity(WINDOW),
        }
    }

    /// Records the zero-day contribution of one assessment, when present.
    pub fn observe(&mut self, assessment: &RiskAssessment) {
        let Some(detail) = assessment
            .contributions
            .iter()
            .find(|contribution| contribution.analyzer == "ai-zeroday")
            .and_then(|contribution| contribution.detail.as_ref())
        else {
            return;
        };
        let Some(sparse) = detail
            .get("sparse_probability_attack")
            .and_then(serde_json::Value::as_f64)
        else {
            return;
        };
        let Some(dense) = detail
            .get("dense_probability_attack")
            .and_then(serde_json::Value::as_f64)
        else {
            return;
        };
        let disagreement = (sparse - dense).abs().clamp(0.0, 1.0);
        let observation = Observation {
            disagreement,
            positive: detail
                .get("positive")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false),
            stage: detail
                .get("stage")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string),
            matched_features: detail
                .get("matched_features")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0),
            document_bytes: detail
                .get("document_bytes")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0),
        };
        if self.observations.len() >= WINDOW {
            self.observations.pop_front();
        }
        self.observations.push_back(observation);
    }

    pub fn report(&self) -> DriftReport {
        let observations = self.observations.len();
        let positives = self
            .observations
            .iter()
            .filter(|item| item.positive)
            .count();
        let below_threshold = observations - positives;
        let disagreements = self
            .observations
            .iter()
            .filter(|item| item.disagreement >= DISAGREEMENT_THRESHOLD)
            .count();
        let disagreement_rate = if observations == 0 {
            0.0
        } else {
            disagreements as f64 / observations as f64
        };
        let mean_disagreement = if observations == 0 {
            0.0
        } else {
            self.observations
                .iter()
                .map(|item| item.disagreement)
                .sum::<f64>()
                / observations as f64
        };
        let max_disagreement = self
            .observations
            .iter()
            .map(|item| item.disagreement)
            .fold(0.0f64, f64::max);
        let mean_matched_features = if observations == 0 {
            0.0
        } else {
            self.observations
                .iter()
                .map(|item| item.matched_features as f64)
                .sum::<f64>()
                / observations as f64
        };
        let mean_document_bytes = if observations == 0 {
            0.0
        } else {
            self.observations
                .iter()
                .map(|item| item.document_bytes as f64)
                .sum::<f64>()
                / observations as f64
        };
        let mut stages = BTreeMap::new();
        for item in &self.observations {
            if let Some(stage) = &item.stage {
                *stages.entry(stage.clone()).or_insert(0) += 1;
            }
        }
        let status = if observations < MIN_OBSERVATIONS {
            "insufficient_data"
        } else if disagreement_rate >= DRIFT_DISAGREEMENT_RATE
            || mean_disagreement >= DISAGREEMENT_THRESHOLD
        {
            "drift"
        } else if disagreement_rate >= WATCH_DISAGREEMENT_RATE
            || mean_disagreement >= WATCH_MEAN_DISAGREEMENT
            || positives * 100 > observations * 60
        {
            "watch"
        } else {
            "stable"
        };
        let mut notes = vec![
            "the monitor reads the existing hybrid model detail; it does not change a decision"
                .to_string(),
            format!("status needs at least {MIN_OBSERVATIONS} model observations"),
            "sparse/dense disagreement is |sparse_p_attack - dense_p_attack| >= 0.35".to_string(),
            "a watch or drift status suggests manual calibration review, not a block".to_string(),
        ];
        if observations < MIN_OBSERVATIONS {
            notes.push(format!(
                "only {observations} observation(s) are in the window; treat the status as provisional"
            ));
        }
        let recommendation = match status {
            "insufficient_data" => {
                "collect at least 20 zero-day model observations before drawing a conclusion"
                    .to_string()
            }
            "stable" => "no action; keep monitoring".to_string(),
            "watch" => {
                "review recent false positives and rebuild calibration offline; do not change thresholds automatically"
                    .to_string()
            }
            _ => {
                "keep deterministic rules authoritative, run offline recalibration and the redteam/fuzz gates, and review model-driven holds before any deployment"
                    .to_string()
            }
        };
        DriftReport {
            status: status.to_string(),
            observations,
            window: WINDOW,
            positives,
            below_threshold,
            disagreements,
            disagreement_rate,
            mean_disagreement,
            max_disagreement,
            mean_matched_features,
            mean_document_bytes,
            stages,
            recommendation,
            notes,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use securitai_risk::{AnalysisStatus, AnalyzerContribution};

    fn assessment(sparse: f64, dense: f64, positive: bool) -> RiskAssessment {
        let mut assessment = RiskAssessment::unavailable("test");
        assessment.status = AnalysisStatus::Complete;
        assessment.analysis_source = "rules+ai-zeroday".to_string();
        assessment.contributions.push(AnalyzerContribution {
            analyzer: "ai-zeroday".to_string(),
            risk_score: if positive { 55.0 } else { 0.0 },
            confidence: 0.8,
            weight: 0.55,
            status: AnalysisStatus::Complete,
            error: None,
            detail: Some(serde_json::json!({
                "sparse_probability_attack": sparse,
                "dense_probability_attack": dense,
                "positive": positive,
                "stage": "sql",
                "matched_features": 12,
                "document_bytes": 80
            })),
        });
        assessment
    }

    #[test]
    fn report_needs_a_minimum_window() {
        let mut monitor = DriftMonitor::new();
        for _ in 0..3 {
            monitor.observe(&assessment(0.9, 0.1, true));
        }
        let report = monitor.report();
        assert_eq!(report.status, "insufficient_data");
        assert_eq!(report.observations, 3);
    }

    #[test]
    fn stable_and_drifting_windows_are_distinguished() {
        let mut stable = DriftMonitor::new();
        for _ in 0..MIN_OBSERVATIONS {
            stable.observe(&assessment(0.10, 0.12, false));
        }
        let report = stable.report();
        assert_eq!(report.status, "stable");
        assert_eq!(report.disagreements, 0);

        let mut drift = DriftMonitor::new();
        for _ in 0..MIN_OBSERVATIONS {
            drift.observe(&assessment(0.95, 0.10, true));
        }
        let report = drift.report();
        assert_eq!(report.status, "drift");
        assert_eq!(report.disagreements, MIN_OBSERVATIONS);
        assert!(report.mean_disagreement > 0.8);
    }

    #[test]
    fn window_and_counts_are_bounded() {
        let mut monitor = DriftMonitor::new();
        for _ in 0..(WINDOW + 40) {
            monitor.observe(&assessment(0.2, 0.2, false));
        }
        let report = monitor.report();
        assert_eq!(report.observations, WINDOW);
        assert_eq!(report.window, WINDOW);
    }

    #[test]
    fn assessments_without_the_zero_day_branch_are_ignored() {
        let mut monitor = DriftMonitor::new();
        monitor.observe(&RiskAssessment::unavailable("test"));
        assert_eq!(monitor.report().observations, 0);
    }
}
