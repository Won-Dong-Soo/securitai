//! TCP payload semantic classifier.
//!
//! This is a separate model from the HTTP semantic classifier.  It is trained
//! in the external training project on visible TCP application payloads and
//! the exported weights are embedded here.  The gateway still needs protocol
//! framing and deterministic rules; this analyzer is one additional signal,
//! not a TCP parser.
//!
//! The model deliberately abstains for events without a `semantic` document
//! or without `protocol=tcp`, so UDP, DNS, process and HTTP events are not
//! scored by it.

use crate::semantic::{ngrams, normalize, payload_document};
use securitai_core::{EventType, Evidence, Recommendation, SecurityEvent};
use securitai_risk::{AnalysisInput, AnalyzerError, AnalyzerOutput, RiskAnalyzer};
use serde::Deserialize;
use serde_json::json;
use std::collections::{HashMap, HashSet};

/// Stable identifier recorded in `analysis_source`.
pub const TCP_SEMANTIC_ANALYZER_ID: &str = "ai-tcp-semantic";

const EMBEDDED_MODEL: &str = include_str!("../../../models/ai-tcp-semantic/model.json");

#[derive(Debug, thiserror::Error)]
pub enum TcpSemanticError {
    #[error("invalid embedded TCP semantic model: {0}")]
    Model(#[from] serde_json::Error),
    #[error("TCP semantic model has no weights")]
    Empty,
}

#[derive(Debug, Clone, Deserialize)]
struct TcpSemanticModel {
    schema: u32,
    model_version: String,
    #[serde(default)]
    trained_at: Option<String>,
    #[serde(default = "default_kind")]
    kind: String,
    ngram_min: usize,
    ngram_max: usize,
    bias: f64,
    threshold: f64,
    #[serde(default = "default_positive_risk")]
    positive_risk: f64,
    #[serde(default = "default_positive_confidence")]
    positive_confidence: f64,
    #[serde(default)]
    block_threshold: Option<f64>,
    weights: HashMap<String, f64>,
}

fn default_kind() -> String {
    "logistic-l2".to_string()
}

fn default_positive_risk() -> f64 {
    100.0
}

fn default_positive_confidence() -> f64 {
    0.90
}

impl TcpSemanticModel {
    fn from_embedded() -> Result<Self, TcpSemanticError> {
        let model: Self = serde_json::from_str(EMBEDDED_MODEL)?;
        if model.schema != 3 || model.weights.is_empty() || model.kind != "logistic-l2" {
            return Err(TcpSemanticError::Empty);
        }
        if model.ngram_min == 0
            || model.ngram_max < model.ngram_min
            || model.ngram_max > 8
            || !model.bias.is_finite()
            || !(0.0..=1.0).contains(&model.threshold)
            || !(0.0..=100.0).contains(&model.positive_risk)
            || !(0.0..=1.0).contains(&model.positive_confidence)
            || model
                .block_threshold
                .is_some_and(|threshold| !(0.0..=1.0).contains(&threshold))
        {
            return Err(TcpSemanticError::Empty);
        }
        Ok(model)
    }

    /// Length-normalised logistic score, matching training's binary TF-IDF L2
    /// document vector.  Only vocabulary n-grams contribute to the norm, just
    /// as the trainer's `TfidfTransformer` did after `CountVectorizer` dropped
    /// out-of-vocabulary terms.
    fn probability(&self, document: &str) -> (f64, f64, usize) {
        let mut seen = HashSet::new();
        let mut sum = 0.0;
        let mut selected = 0usize;
        for gram in ngrams(document, self.ngram_min, self.ngram_max) {
            if !seen.insert(gram.clone()) {
                continue;
            }
            if let Some(weight) = self.weights.get(&gram) {
                sum += weight;
                selected += 1;
            }
        }
        let norm = (selected.max(1) as f64).sqrt();
        let score = self.bias + sum / norm;
        let probability = 1.0 / (1.0 + (-score).exp());
        (probability, score, selected)
    }
}

/// The embedded TCP payload classifier.
#[derive(Debug, Clone)]
pub struct TcpSemanticAnalyzer {
    model: TcpSemanticModel,
}

impl TcpSemanticAnalyzer {
    pub fn from_embedded() -> Result<Self, TcpSemanticError> {
        Ok(Self {
            model: TcpSemanticModel::from_embedded()?,
        })
    }

    pub fn model_version(&self) -> &str {
        &self.model.model_version
    }

    pub fn trained_at(&self) -> Option<&str> {
        self.model.trained_at.as_deref()
    }

    pub fn threshold(&self) -> f64 {
        self.model.threshold
    }

    pub fn score_event(&self, event: &SecurityEvent) -> (f64, f64) {
        let document = payload_document(event);
        if document.is_empty() {
            return (0.5, 0.0);
        }
        let (probability, score, _) = self.model.probability(&normalize(&document));
        (probability, score)
    }
}

impl RiskAnalyzer for TcpSemanticAnalyzer {
    fn id(&self) -> &'static str {
        TCP_SEMANTIC_ANALYZER_ID
    }

    fn reliability(&self) -> f32 {
        0.95
    }

    fn analyze(&self, input: &AnalysisInput<'_>) -> Result<AnalyzerOutput, AnalyzerError> {
        if !applies_to(input.event) {
            return Ok(AnalyzerOutput::new(0.0, 0.0, 1.0));
        }
        let document = payload_document(input.event);
        if document.is_empty() {
            return Ok(AnalyzerOutput::new(0.0, 0.0, 1.0));
        }

        let (probability, score, features) = self.model.probability(&normalize(&document));
        let positive = probability >= self.model.threshold;
        let risk = if positive {
            self.model.positive_risk
        } else {
            probability * 100.0
        }
        .clamp(0.0, 100.0) as f32;
        let confidence = if positive {
            probability.max(self.model.positive_confidence)
        } else {
            (1.0 - probability).max(0.02)
        } as f32;
        let prediction = if positive { "attack" } else { "normal" };
        let evidence = vec![
            Evidence::new(
                format!("{TCP_SEMANTIC_ANALYZER_ID}:label"),
                format!(
                    "TCP semantic model predicted '{prediction}' (p={probability:.4}, score={score:.4})"
                ),
                confidence,
            ),
            Evidence::new(
                format!("{TCP_SEMANTIC_ANALYZER_ID}:model"),
                format!(
                    "{} TCP payload n-gram model {}",
                    self.model.model_version,
                    self.model.trained_at.as_deref().unwrap_or("unknown")
                ),
                1.0,
            ),
        ];
        let mut output = AnalyzerOutput::new(risk, confidence, 1.0 - confidence)
            .with_evidence(evidence)
            .with_detail(json!({
                "engine": "tcp-semantic-logistic-l2",
                "model_id": TCP_SEMANTIC_ANALYZER_ID,
                "model_version": self.model.model_version,
                "probability": probability,
                "raw_score": score,
                "features": features,
                "prediction": prediction,
                "block_threshold": self.model.block_threshold,
                "document_bytes": document.len(),
            }));
        output = if positive {
            output.with_recommendation(Recommendation::Block)
        } else {
            output.with_recommendation(Recommendation::Allow)
        };
        Ok(output)
    }
}

/// The model is for plaintext TCP application payloads only.
pub fn applies_to(event: &SecurityEvent) -> bool {
    matches!(event.event_type, EventType::NetworkConnection)
        && event
            .feature_str("protocol")
            .is_some_and(|protocol| protocol.eq_ignore_ascii_case("tcp"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use securitai_core::{EventSource, SecurityEvent};

    fn event(payload: &str) -> SecurityEvent {
        SecurityEvent::new(EventSource::Network, EventType::NetworkConnection)
            .with_feature("remote_address", "127.0.0.1")
            .with_feature("protocol", "tcp")
            .with_feature("semantic", format!("\n{payload}"))
    }

    #[test]
    fn embedded_tcp_model_separates_protocol_safe_and_attack_payloads() {
        let analyzer = TcpSemanticAnalyzer::from_embedded().unwrap();
        let threshold = analyzer.threshold();
        for benign in [
            "PING\r\n",
            "PONG\r\n",
            "DATA\r\n",
            "GET /api/items?page=2 HTTP/1.1\r\nHost: app.example.com\r\n\r\n",
            "SELECT id, name FROM users WHERE id = 42",
            "hello world",
        ] {
            let (probability, _) = analyzer.score_event(&event(benign));
            assert!(
                probability < threshold,
                "benign TCP payload '{benign}' scored {probability}"
            );
        }
        for attack in [
            "username=admin&password=x' OR '1'='1",
            "; id",
            "../../../../etc/passwd",
            "name={{7*7}}",
            "url=http://169.254.169.254/latest/meta-data/",
        ] {
            let (probability, _) = analyzer.score_event(&event(attack));
            assert!(
                probability >= threshold,
                "attack TCP payload '{attack}' scored {probability}"
            );
        }
    }

    #[test]
    fn only_tcp_network_events_are_scored() {
        let tcp = event("PING");
        assert!(applies_to(&tcp));
        let udp = SecurityEvent::new(EventSource::Network, EventType::NetworkConnection)
            .with_feature("remote_address", "127.0.0.1")
            .with_feature("protocol", "udp")
            .with_feature("semantic", "\nPING");
        assert!(!applies_to(&udp));
        let http = SecurityEvent::new(EventSource::Web, EventType::HttpRequest)
            .with_feature("protocol", "tcp")
            .with_feature("semantic", "\nhello");
        assert!(!applies_to(&http));
    }

    #[test]
    fn an_event_without_a_payload_abstains() {
        let analyzer = TcpSemanticAnalyzer::from_embedded().unwrap();
        let bare = SecurityEvent::new(EventSource::Network, EventType::NetworkConnection)
            .with_feature("remote_address", "127.0.0.1")
            .with_feature("protocol", "tcp");
        let (probability, score) = analyzer.score_event(&bare);
        assert_eq!(probability, 0.5);
        assert_eq!(score, 0.0);
    }
}
