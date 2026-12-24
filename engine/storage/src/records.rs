//! Row types returned by the storage layer.

use crate::audit::AuditEntry;
use securitai_core::{EventId, Evidence, SecurityEvent};
use securitai_policy::PolicyDecision;
use securitai_risk::{AnalysisStatus, RiskAssessment};
use serde::{Deserialize, Serialize};

/// A stored event plus persistence metadata.
#[derive(Debug, Clone, PartialEq)]
pub struct StoredEvent {
    pub event: SecurityEvent,
    pub ingested_at: i64,
}

/// What the engine wants persisted for one evaluated event.
#[derive(Debug, Clone, PartialEq)]
pub struct DetectionRecord {
    pub detection_id: String,
    pub event_id: EventId,
    pub decided_at: i64,
    pub decision: PolicyDecision,
    pub assessment: RiskAssessment,
    pub matched_rule_ids: Vec<String>,
    pub reason: String,
    pub analysis_failure: bool,
}

/// A detection as read back from the database.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct StoredDetection {
    pub detection_id: String,
    pub event_id: String,
    pub decided_at: i64,
    pub decision: PolicyDecision,
    pub risk_score: f32,
    pub confidence: f32,
    pub uncertainty: f32,
    pub analysis_source: String,
    pub analysis_status: AnalysisStatus,
    pub matched_rule_ids: Vec<String>,
    pub evidence: Vec<Evidence>,
    pub reason: String,
    pub analysis_failure: bool,
}

/// One event of an incident's correlated timeline.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ContextTimelineRow {
    pub event_id: String,
    pub timestamp: i64,
    pub event_type: String,
    /// `None` when the event was never evaluated (for example, a burst
    /// generator event or a duplicate that was filtered before analysis).
    pub decision: Option<PolicyDecision>,
    pub risk_score: Option<f32>,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DecisionExplanation {
    pub detection: StoredDetection,
    pub event: SecurityEvent,
    pub ingested_at: i64,
    /// Audit entries whose target is this decision's event id.
    pub audit: Vec<AuditEntry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionCursor {
    pub decided_at: i64,
    pub rowid: i64,
}

impl std::fmt::Display for DecisionCursor {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}:{}", self.decided_at, self.rowid)
    }
}

impl std::str::FromStr for DecisionCursor {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (decided_at, rowid) = value
            .split_once(':')
            .ok_or_else(|| format!("cursor '{value}' must be DECIDED_AT:ROWID"))?;
        Ok(Self {
            decided_at: decided_at
                .parse()
                .map_err(|_| format!("invalid cursor timestamp '{decided_at}'"))?,
            rowid: rowid
                .parse()
                .map_err(|_| format!("invalid cursor rowid '{rowid}'"))?,
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DecisionFilter {
    /// HTTP, TCP, DNS, SMB or OTHER; empty means every protocol.
    pub protocols: Vec<String>,
    /// allow, allow_and_log, hold or block; empty means every decision.
    pub decisions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RecentDecision {
    pub detection_id: String,
    pub event_id: String,
    pub decided_at: i64,
    pub decision: PolicyDecision,
    pub risk_score: f32,
    pub analysis_status: AnalysisStatus,
    pub analysis_source: String,
    pub reason: String,
    pub event_type: String,
    /// HTTP, TCP, DNS, SMB or OTHER.
    pub protocol: String,
    pub summary: String,
    /// Opaque `DECIDED_AT:ROWID` cursor for checkpoint/resume.
    pub cursor: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IncidentRecord {
    pub incident_id: String,
    pub title: String,
    pub severity: String,
    pub status: String,
    pub context_id: Option<String>,
    pub first_seen: i64,
    pub last_seen: i64,
    pub event_count: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuarantinedFileRecord {
    pub quarantine_id: String,
    pub original_path: String,
    pub stored_path: String,
    pub sha256: String,
    pub size_bytes: i64,
    pub reason: Option<String>,
    pub quarantined_at: i64,
    pub restored_at: Option<i64>,
}

/// One containment action, including dry runs and releases.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContainmentRecord {
    pub containment_id: String,
    pub detection_id: Option<String>,
    pub event_id: Option<String>,
    pub original_path: String,
    pub stored_path: Option<String>,
    pub sha256: String,
    pub size_bytes: i64,
    pub original_mode: Option<i64>,
    /// Who started the action: agent, cli, proxy or repeat.
    pub source: String,
    pub decision: PolicyDecision,
    pub reason: Option<String>,
    pub dry_run: bool,
    pub original_removed: bool,
    pub created_at: i64,
    pub expires_at: Option<i64>,
    pub released_at: Option<i64>,
    pub released_by: Option<String>,
    /// Second operator who approved the release. Both names are recorded.
    pub second_approver: Option<String>,
    pub release_reason: Option<String>,
}

/// Latency and exposure metrics used by the zero-day posture report.
///
/// No field is fabricated when there is no data: an average is `None` until a
/// matching row exists.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct RecoveryMetrics {
    /// Mean time between an event timestamp and its stored decision.
    pub mean_detection_latency_ms: Option<f64>,
    /// Mean time between a block decision and the containment it triggered.
    pub mean_time_to_contain_ms: Option<f64>,
    /// Age of the oldest containment that has not been released.
    pub oldest_open_containment_ms: Option<i64>,
    pub open_containments: usize,
}

/// A rule installed with an expiry (a virtual patch).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VirtualPatchRecord {
    pub rule_id: String,
    pub name: String,
    pub expires_at: i64,
    pub installed_at: i64,
    pub enabled: bool,
}

/// Counters for containment activity.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ContainmentSummary {
    pub total: usize,
    pub dry_run: usize,
    pub released: usize,
    pub original_removed: usize,
}

/// A hash that another host contained.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetBlockedHash {
    pub sha256: String,
    pub source: String,
    pub first_seen: i64,
    pub last_seen: i64,
    pub hits: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LicenseCacheEntry {
    pub license_id: String,
    pub user_id: Option<String>,
    pub tier: String,
    pub status: String,
    pub issued_at: i64,
    pub expires_at: i64,
    pub offline_grace_ends_at: Option<i64>,
    /// Cached signed payload, verified on every start.
    pub payload_json: Option<String>,
    pub signature: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeviceInfo {
    pub device_id: String,
    pub hostname: String,
    pub platform: String,
    pub arch: String,
    pub app_version: String,
    pub registered_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelRegistryEntry {
    pub model_id: String,
    pub name: String,
    pub version: String,
    pub status: String,
    pub integrity: Option<String>,
    pub path: Option<String>,
    pub installed_at: i64,
}

/// A web transaction: one request and the response it produced.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TransactionRecord {
    pub transaction_id: String,
    pub started_at: i64,
    pub completed_at: Option<i64>,
    pub client_addr: String,
    /// `forward` or `reverse`.
    pub mode: String,
    /// `plain`, `tunnel` (CONNECT without decryption) or `mitm`.
    pub tls_mode: String,
    pub host: String,
    pub port: u16,
    /// open | completed | request_blocked | response_blocked | tunneled | error
    pub status: String,
    pub request_decision: Option<PolicyDecision>,
    pub response_decision: Option<PolicyDecision>,
    pub request_risk: Option<f32>,
    pub response_risk: Option<f32>,
    pub latency_ms: Option<i64>,
    pub error: Option<String>,
    pub bytes_in: i64,
    pub bytes_out: i64,
}

impl TransactionRecord {
    pub fn new(
        transaction_id: impl Into<String>,
        client_addr: impl Into<String>,
        mode: &str,
        tls_mode: &str,
        host: impl Into<String>,
        port: u16,
    ) -> Self {
        Self {
            transaction_id: transaction_id.into(),
            started_at: securitai_core::time::now_millis(),
            completed_at: None,
            client_addr: client_addr.into(),
            mode: mode.to_string(),
            tls_mode: tls_mode.to_string(),
            host: host.into(),
            port,
            status: "open".to_string(),
            request_decision: None,
            response_decision: None,
            request_risk: None,
            response_risk: None,
            latency_ms: None,
            error: None,
            bytes_in: 0,
            bytes_out: 0,
        }
    }
}

/// A transaction as read back from the database.
pub type TransactionSummary = TransactionRecord;

/// Filter for `transactions list` / the dashboard.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TransactionFilter {
    pub host: Option<String>,
    pub status: Option<String>,
    pub decision: Option<String>,
}

/// One HTTP message (request or response) inside a transaction.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HttpMessageRecord {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message_id: Option<i64>,
    pub transaction_id: String,
    pub direction: String,
    /// `GET /path HTTP/1.1` or `200 OK`.
    pub head_line: String,
    pub method: Option<String>,
    pub status: Option<i64>,
    pub target: Option<String>,
    /// Already redacted before it reaches this type.
    pub headers: Vec<(String, String)>,
    pub body_sha256: Option<String>,
    pub body_size: i64,
    pub body_truncated: bool,
    pub content_type: Option<String>,
    pub content_encoding: Option<String>,
    pub captured_at: i64,
}

/// One model's contribution to a transaction direction.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelInferenceRecord {
    pub inference_id: String,
    pub transaction_id: String,
    pub direction: String,
    pub model_id: String,
    pub model_version: Option<String>,
    pub label: Option<String>,
    pub risk_score: Option<f32>,
    pub confidence: Option<f32>,
    /// True when the input was outside the model's training distribution.
    pub ood: bool,
    /// False when the model does not apply to this direction at all.
    pub applicable: bool,
    pub processing_us: Option<u64>,
    pub error: Option<String>,
    pub detail: Option<serde_json::Value>,
}

/// Aggregated counters used by `status` / `diagnostics`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct StorageStats {
    pub events: usize,
    pub detections: usize,
    pub blocked: usize,
    pub held: usize,
    pub allowed: usize,
    pub analysis_failures: usize,
    pub rules: usize,
    pub incidents: usize,
    pub quarantined: usize,
    pub audit_entries: usize,
    pub license_cache_entries: usize,
    pub model_registry_entries: usize,
    pub transactions: usize,
    pub stored_bodies: usize,
}

/// Analyst disposition stored next to a detection (local feedback only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalystFeedbackRecord {
    pub detection_id: String,
    /// `confirmed_threat`, `false_positive` or `needs_more_info`.
    pub label: String,
    pub note: String,
    pub analyst: String,
    pub created_at: i64,
}

/// A time-limited break-glass token grant. The token hash is never returned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BreakGlassTokenRecord {
    pub token_id: String,
    pub patch_id: String,
    pub operator: String,
    pub reason: String,
    pub created_at: i64,
    pub expires_at: i64,
    pub used_at: Option<i64>,
    pub used_operator: Option<String>,
    pub used_reason: Option<String>,
    /// `unused`, `pending` (used, post-review required), `reviewed` or `expired`.
    pub review_status: String,
    pub reviewed_by: Option<String>,
    pub reviewed_at: Option<i64>,
    pub review_note: Option<String>,
}

/// Persistent behaviour-chain state for one context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CircuitStateRecord {
    pub context_key: String,
    pub stages: Vec<String>,
    pub last_seen: i64,
    pub updated_at: i64,
}

/// One approved response playbook run that can be inspected and rolled back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PlaybookRunRecord {
    pub run_id: String,
    pub action: String,
    pub target: String,
    pub status: String,
    pub detail_json: String,
    pub created_at: i64,
    pub created_by: String,
    pub second_approver: String,
    pub rolled_back_at: Option<i64>,
    pub rolled_back_by: Option<String>,
    pub rollback_reason: Option<String>,
}
