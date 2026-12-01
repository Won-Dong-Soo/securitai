//! Transaction lifecycle: one request, its response, and both decisions.
//!
//! The proxy creates a transaction before the request is forwarded and closes
//! it once the response has been delivered or replaced. Each direction is
//! evaluated independently through [`SecurityEngine::evaluate`], so rules,
//! risk and policy stay the single decision path; this module only adds the
//! bookkeeping the gateway needs:
//!
//! * the transaction row and its two decisions,
//! * the redacted request/response metadata,
//! * the stored body (full capture, encrypted separately),
//! * one `model_inferences` row per model that produced a detail payload.

use crate::{EngineError, SecurityEngine};
use securitai_core::{time, SecurityEvent};
use securitai_policy::PolicyDecision;
use securitai_storage::{
    HttpMessageRecord, ModelInferenceRecord, TransactionRecord, TransactionSummary,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// How the transaction reached the gateway.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyMode {
    Forward,
    Reverse,
}

impl ProxyMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            ProxyMode::Forward => "forward",
            ProxyMode::Reverse => "reverse",
        }
    }
}

/// How TLS was handled for this transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsMode {
    /// Plain HTTP.
    Plain,
    /// CONNECT tunnel: bytes were relayed without decryption.
    Tunnel,
    /// Terminated locally with a generated certificate and inspected.
    Mitm,
}

impl TlsMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            TlsMode::Plain => "plain",
            TlsMode::Tunnel => "tunnel",
            TlsMode::Mitm => "mitm",
        }
    }
}

#[derive(Debug, Clone)]
pub struct TransactionMeta {
    pub transaction_id: String,
    pub client_addr: String,
    pub mode: ProxyMode,
    pub tls_mode: TlsMode,
    pub host: String,
    pub port: u16,
}

impl TransactionMeta {
    pub fn new(
        client_addr: impl Into<String>,
        mode: ProxyMode,
        tls_mode: TlsMode,
        host: impl Into<String>,
        port: u16,
    ) -> Self {
        Self {
            transaction_id: uuid::Uuid::new_v4().to_string(),
            client_addr: client_addr.into(),
            mode,
            tls_mode,
            host: host.into(),
            port,
        }
    }
}

/// What the caller needs to enforce one direction's decision.
#[derive(Debug, Clone)]
pub struct DirectionOutcome {
    pub decision: PolicyDecision,
    pub risk: f32,
    pub confidence: f32,
    pub reason: String,
    pub analysis_failure: bool,
    pub matched_rule_ids: Vec<String>,
    pub detection_id: String,
    pub event_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Request,
    Response,
}

impl Direction {
    fn as_str(&self) -> &'static str {
        match self {
            Direction::Request => "request",
            Direction::Response => "response",
        }
    }
}

impl SecurityEngine {
    /// Creates the transaction row (idempotent).
    pub fn begin_transaction(&self, meta: &TransactionMeta) -> Result<(), EngineError> {
        let record = TransactionRecord::new(
            meta.transaction_id.clone(),
            meta.client_addr.clone(),
            meta.mode.as_str(),
            meta.tls_mode.as_str(),
            meta.host.clone(),
            meta.port,
        );
        self.storage().insert_transaction(&record)?;
        Ok(())
    }

    /// Evaluates one direction, persists the decision, the message, the body
    /// and every model's contribution, and returns what to enforce.
    pub fn evaluate_direction(
        &self,
        meta: &TransactionMeta,
        direction: Direction,
        event: &SecurityEvent,
        body: &[u8],
    ) -> Result<DirectionOutcome, EngineError> {
        let evaluated = self.evaluate(event)?;
        self.storage().set_detection_transaction(
            &evaluated.detection_id,
            &meta.transaction_id,
        )?;
        self.storage().set_transaction_decision(
            &meta.transaction_id,
            direction.as_str(),
            evaluated.outcome.decision,
            evaluated.assessment.risk_score,
        )?;

        // Body + message metadata.
        let (body_sha256, body_size) = if self.config().capture_bodies && !body.is_empty() {
            let (_, digest) = self
                .storage()
                .store_body(&meta.transaction_id, direction.as_str(), body)?;
            (Some(digest), body.len() as i64)
        } else {
            (
                (!body.is_empty()).then(|| securitai_core::hash::sha256_hex(body)),
                body.len() as i64,
            )
        };

        let message = HttpMessageRecord {
            message_id: None,
            transaction_id: meta.transaction_id.clone(),
            direction: direction.as_str().to_string(),
            head_line: head_line(event),
            method: event.feature_str("method").map(str::to_string),
            status: event.feature_i64("status"),
            target: event
                .feature_str("path")
                .map(str::to_string)
                .or_else(|| event.feature_str("url").map(str::to_string)),
            headers: headers_of(event),
            body_sha256,
            body_size,
            body_truncated: event
                .feature("truncated")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            content_type: event.feature_str("content_type").map(str::to_string),
            content_encoding: event.feature_str("content_encoding").map(str::to_string),
            captured_at: time::now_millis(),
        };
        self.storage().insert_http_message(&message)?;

        self.record_inferences(meta, direction, &evaluated.assessment.contributions)?;

        Ok(DirectionOutcome {
            decision: evaluated.outcome.decision,
            risk: evaluated.assessment.risk_score,
            confidence: evaluated.assessment.confidence,
            reason: evaluated.outcome.reason.clone(),
            analysis_failure: evaluated.outcome.analysis_failure,
            matched_rule_ids: evaluated.outcome.matched_rule_ids.clone(),
            detection_id: evaluated.detection_id,
            event_id: event.event_id.as_string(),
        })
    }

    fn record_inferences(
        &self,
        meta: &TransactionMeta,
        direction: Direction,
        contributions: &[securitai_risk::AnalyzerContribution],
    ) -> Result<(), EngineError> {
        for contribution in contributions {
            let Some(detail) = contribution.detail.as_ref() else {
                continue;
            };
            let model_id = detail
                .get("model_id")
                .and_then(Value::as_str)
                .unwrap_or(contribution.analyzer.as_str())
                .to_string();
            let record = ModelInferenceRecord {
                inference_id: uuid::Uuid::new_v4().to_string(),
                transaction_id: meta.transaction_id.clone(),
                direction: direction.as_str().to_string(),
                model_id: model_id.clone(),
                model_version: detail
                    .get("model_version")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                label: detail.get("label").and_then(Value::as_str).map(str::to_string),
                risk_score: Some(contribution.risk_score),
                confidence: Some(contribution.confidence),
                ood: detail.get("ood").and_then(Value::as_bool).unwrap_or(false),
                applicable: detail
                    .get("applicable")
                    .and_then(Value::as_bool)
                    .unwrap_or(true),
                processing_us: detail.get("processing_us").and_then(Value::as_u64),
                error: contribution.error.clone(),
                detail: Some(detail.clone()),
            };
            self.storage().insert_model_inference(&record)?;
        }
        Ok(())
    }

    /// Closes the transaction with its final status.
    pub fn finish_transaction(
        &self,
        meta: &TransactionMeta,
        status: &str,
        latency_ms: i64,
        error: Option<&str>,
        bytes_in: i64,
        bytes_out: i64,
    ) -> Result<(), EngineError> {
        self.storage().complete_transaction(
            &meta.transaction_id,
            status,
            latency_ms,
            error,
            bytes_in,
            bytes_out,
        )?;
        Ok(())
    }

    pub fn transaction(&self, id: &str) -> Result<Option<TransactionSummary>, EngineError> {
        Ok(self.storage().transaction(id)?)
    }

    /// Applies an observe/enforce policy to a decision: in observe mode a block
    /// is downgraded to hold and recorded as "would have blocked".
    pub fn effective_decision(&self, decision: PolicyDecision, enforce: bool) -> PolicyDecision {
        if enforce {
            decision
        } else if decision == PolicyDecision::Block {
            PolicyDecision::Hold
        } else {
            decision
        }
    }
}

fn head_line(event: &SecurityEvent) -> String {
    let method = event.feature_str("method").unwrap_or("?");
    let target = event
        .feature_str("path")
        .or_else(|| event.feature_str("url"))
        .unwrap_or("/");
    match event.feature_i64("status") {
        Some(status) => format!(
            "{status} {}",
            event.feature_str("status_message").unwrap_or("")
        )
        .trim()
        .to_string(),
        None => format!("{method} {target}"),
    }
}

fn headers_of(event: &SecurityEvent) -> Vec<(String, String)> {
    event
        .feature("headers")
        .and_then(Value::as_object)
        .map(|map| {
            map.iter()
                .filter_map(|(name, value)| {
                    value.as_str().map(|text| (name.clone(), text.to_string()))
                })
                .collect()
        })
        .unwrap_or_default()
}
