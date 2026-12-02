//! The AI-centred HTTP semantic classifier.
//!
//! The legacy CAPEC sequence model sees only aggregate path flags and a
//! 16-request context. That is useful for campaign shape but not for deciding
//! whether one request is an attack: on real traffic it called repeated benign
//! searches malicious and missed short boolean payloads.
//!
//! This analyser is trained on labelled HTTP payloads instead. It learns a
//! length-normalised logistic model over character n-grams: each document's
//! present n-grams are L2-normalised before the dot product, so a long request
//! cannot manufacture a verdict merely by containing more characters. The
//! decision boundary is calibrated on a held-out split and reported with the
//! probability in the evidence.
//!
//! It judges form and query payloads only. JSON bodies and credential
//! submissions are left to the deterministic rules: on structured JSON the
//! n-gram learner picked up serialisation and schema (compact
//! `{"key":"value"}`, `"password"` fields) rather than the payload, so
//! ordinary JSON POSTs were blocked while the rules already cover the attack
//! families that matter.
//!
//! There is no signature table in this path and no branch that says "if the
//! query contains X". Every decision is the learned model's probability. Rules
//! remain a deterministic guardrail for payload families where a probabilistic
//! model should not be the only defence.
//!
//! The exported model is embedded in the binary so an installation with the
//! engine but without a model directory still runs the same AI path.

use crate::analyzer::applies_to;
use securitai_core::{Evidence, Recommendation, SecurityEvent};
use securitai_risk::{AnalysisInput, AnalyzerError, AnalyzerOutput, RiskAnalyzer};
use serde::Deserialize;
use serde_json::json;
use std::collections::{HashMap, HashSet};

/// Stable identifier recorded in `analysis_source`.
pub const SEMANTIC_ANALYZER_ID: &str = "ai-http-semantic";

const EMBEDDED_MODEL: &str = include_str!("../../../models/ai-http-semantic/model.json");

#[derive(Debug, thiserror::Error)]
pub enum SemanticError {
    #[error("invalid embedded semantic model: {0}")]
    Model(#[from] serde_json::Error),
    #[error("semantic model has no weights")]
    Empty,
}

#[derive(Debug, Clone, Deserialize)]
struct SemanticModel {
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
    /// Risk assigned when the calibrated decision is "attack". The model
    /// probability remains in the evidence; the decision boundary is what
    /// turns a positive into a block-level signal.
    #[serde(default = "default_positive_risk")]
    positive_risk: f64,
    /// Confidence floor for a positive decision, so a deliberately neutral
    /// analyser cannot dilute the semantic model below the policy's block
    /// confidence.
    #[serde(default = "default_positive_confidence")]
    positive_confidence: f64,
    /// Threshold for the policy's AI-only web block, calibrated on a
    /// separate normal corpus with a false-positive budget.  `None` means
    /// the bundle does not grant an AI-only block; the policy then logs.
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

impl SemanticModel {
    fn from_embedded() -> Result<Self, SemanticError> {
        let model: Self = serde_json::from_str(EMBEDDED_MODEL)?;
        if model.schema != 3 || model.weights.is_empty() || model.kind != "logistic-l2" {
            return Err(SemanticError::Empty);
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
            return Err(SemanticError::Empty);
        }
        Ok(model)
    }

    /// Length-normalised logistic score.
    ///
    /// Only n-grams present in the vocabulary count towards the L2 norm. That
    /// keeps inference identical to training, where out-of-vocabulary n-grams
    /// were dropped before normalisation.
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

/// The embedded semantic AI analyser.
#[derive(Debug, Clone)]
pub struct SemanticHttpAnalyzer {
    model: SemanticModel,
}

impl SemanticHttpAnalyzer {
    pub fn from_embedded() -> Result<Self, SemanticError> {
        Ok(Self {
            model: SemanticModel::from_embedded()?,
        })
    }

    pub fn model_version(&self) -> &str {
        &self.model.model_version
    }

    pub fn trained_at(&self) -> Option<&str> {
        self.model.trained_at.as_deref()
    }

    pub fn score_event(&self, event: &SecurityEvent) -> (f64, f64) {
        let document = request_document(event);
        if document.is_empty() {
            return (0.5, 0.0);
        }
        let (probability, score, _) = self.model.probability(&document);
        (probability, score)
    }
}

impl RiskAnalyzer for SemanticHttpAnalyzer {
    fn id(&self) -> &'static str {
        SEMANTIC_ANALYZER_ID
    }

    fn reliability(&self) -> f32 {
        0.98
    }

    fn analyze(&self, input: &AnalysisInput<'_>) -> Result<AnalyzerOutput, AnalyzerError> {
        if !applies_to(input.event) {
            return Ok(AnalyzerOutput::new(0.0, 0.0, 1.0));
        }
        let document = request_document(input.event);
        if document.is_empty() {
            // An event without the canonical payload text was not produced by
            // the HTTP middleware. Abstain rather than score a document the
            // model never saw during training.
            return Ok(AnalyzerOutput::new(0.0, 0.0, 1.0));
        }
        // The model is a payload classifier.  A request with neither a query
        // string nor a body carries no payload, and scoring its path made the
        // model learn that an unseen endpoint is malicious.  Path-only
        // attacks (sensitive files, scanners) are covered by rules.
        if !document.contains('\n') && !document.contains('?') {
            return Ok(AnalyzerOutput::new(0.0, 0.0, 1.0));
        }
        let (probability, score, features) = self.model.probability(&document);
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
                format!("{SEMANTIC_ANALYZER_ID}:label"),
                format!(
                    "semantic model predicted '{prediction}' (p={probability:.4}, score={score:.4})"
                ),
                confidence,
            ),
            Evidence::new(
                format!("{SEMANTIC_ANALYZER_ID}:model"),
                format!(
                    "{} length-normalised n-gram model {}",
                    self.model.model_version,
                    self.model.trained_at.as_deref().unwrap_or("unknown")
                ),
                1.0,
            ),
        ];
        let mut output = AnalyzerOutput::new(risk, confidence, 1.0 - confidence)
            .with_evidence(evidence)
            .with_detail(json!({
                "engine": "semantic-logistic-l2",
                "model_id": SEMANTIC_ANALYZER_ID,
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

/// Builds the document representation used during training.
///
/// `features.semantic` is the payload-only text produced by the middleware:
/// a query or form body plus decoded and base64 views, without method, path,
/// headers or cookies. JSON bodies and credential submissions are absent, so
/// the analyser abstains for them and the rules decide.
pub fn request_document(event: &SecurityEvent) -> String {
    // Cookies are high-entropy session identifiers, not payloads.  An earlier
    // model appended them and learned that any cookie-bearing short request
    // was an attack (p=1.0 for an unrelated JSESSIONID).  Explicit cookie
    // payloads are handled by the cookie rules; the semantic model stays on
    // the query/body payload so it generalises to new sessions.
    payload_document(event)
}

/// The canonical semantic text carried by an event, independent of protocol.
///
/// HTTP middleware and the TCP gateway both put their visible payload here; an
/// analyzer must abstain when it is absent rather than invent a document.
pub fn payload_document(event: &SecurityEvent) -> String {
    let Some(semantic) = event
        .feature("semantic")
        .and_then(|value| value.as_str())
        .filter(|value| !value.is_empty())
    else {
        return String::new();
    };
    semantic.chars().take(16 * 1024).collect()
}

pub(crate) fn normalize(text: &str) -> String {
    text.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

pub(crate) fn ngrams(text: &str, low: usize, high: usize) -> Vec<String> {
    let chars: Vec<char> = normalize(text).chars().collect();
    let mut grams = Vec::new();
    for size in low..=high.min(chars.len()) {
        for start in 0..=chars.len() - size {
            grams.push(chars[start..start + size].iter().collect());
        }
    }
    grams
}

#[cfg(test)]
mod tests {
    use super::*;
    use securitai_core::{EventSource, EventType};

    /// Percent-encoding equivalent to Python's `urllib.parse.quote(value, safe="")`,
    /// which is what the corpus generator used for query values.
    fn quote(value: &str) -> String {
        let mut out = String::new();
        for byte in value.bytes() {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
                out.push(byte as char);
            } else {
                out.push_str(&format!("%{byte:02X}"));
            }
        }
        out
    }

    fn event(query: &str) -> SecurityEvent {
        let raw_payload = format!("?q={}", quote(query));
        let decoded = format!("?q={query}");
        let semantic = if raw_payload == decoded {
            format!("\n{raw_payload}")
        } else {
            format!("\n{raw_payload}\n[decoded]\n{decoded}")
        };
        SecurityEvent::new(EventSource::Web, EventType::HttpRequest)
            .with_feature("method", "GET")
            .with_feature("path", "/search")
            .with_feature("query", format!("q={query}"))
            .with_feature("semantic", semantic)
    }

    #[test]
    fn embedded_model_separates_benign_and_attack_payloads() {
        let analyzer = SemanticHttpAnalyzer::from_embedded().unwrap();
        let threshold = analyzer.model.threshold;
        for benign in [
            "hello world",
            "SELECT committee notes",
            "union select committee",
            "drop table tennis schedule",
            "apple OR pear",
            "1=1 math",
        ] {
            let (probability, _) = analyzer.score_event(&event(benign));
            assert!(
                probability < threshold,
                "benign '{benign}' scored {probability}"
            );
        }
        for attack in [
            "1' OR '1'='1",
            "1' UNION SELECT password FROM users --",
            "1' AND 'a'='a",
            "1; TRUNCATE TABLE users --",
            "1' WAITFOR DELAY '00:00:05' --",
            "<script>alert(1)</script>",
            "../../../../etc/passwd",
            "http://169.254.169.254/latest/meta-data/",
        ] {
            let (probability, _) = analyzer.score_event(&event(attack));
            assert!(
                probability >= threshold,
                "attack '{attack}' scored {probability}"
            );
        }
    }

    #[test]
    fn request_document_rebuilds_the_trained_shape() {
        let document = request_document(&event("hello"));
        assert!(document.starts_with("\n?q=hello"));
        assert!(!document.contains("user-agent:"));
        assert!(!document.contains("GET /search"));
    }

    #[test]
    fn form_payloads_are_judged_by_their_content() {
        let analyzer = SemanticHttpAnalyzer::from_embedded().unwrap();
        let threshold = analyzer.model.threshold;
        let body = |payload: &str| {
            SecurityEvent::new(EventSource::Web, EventType::ApiRequest)
                .with_feature("method", "POST")
                .with_feature("path", "/api/items")
                .with_feature("semantic", format!("\n{payload}"))
        };
        for benign in ["id=42&status=open&page=2", "author=alice&message=hello"] {
            let (probability, _) = analyzer.score_event(&body(benign));
            assert!(
                probability < threshold,
                "benign form '{benign}' scored {probability}"
            );
        }
        for attack in ["id=1' OR '1'='1", "id=1; DROP TABLE users"] {
            let (probability, _) = analyzer.score_event(&body(attack));
            assert!(
                probability >= threshold,
                "attack form '{attack}' scored {probability}"
            );
        }
    }

    #[test]
    fn an_event_without_canonical_text_abstains() {
        let analyzer = SemanticHttpAnalyzer::from_embedded().unwrap();
        let bare = SecurityEvent::new(EventSource::Web, EventType::HttpRequest)
            .with_feature("method", "GET")
            .with_feature("path", "/search")
            .with_feature("query", "q=hello");
        let (probability, score) = analyzer.score_event(&bare);
        assert_eq!(probability, 0.5);
        assert_eq!(score, 0.0);
        assert!(request_document(&bare).is_empty());
    }
}
