//! Status and diagnostic snapshots.

use securitai_event::{DeadLetterEntry, EventMetricsSnapshot, QueueStats};
use securitai_storage::{AuditChainStatus, DeviceInfo, StorageStats};
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct StatusSnapshot {
    pub version: String,
    pub started_at: i64,
    pub uptime_ms: i64,
    pub database_path: String,
    pub schema_version: i64,
    pub enforcement: String,
    pub enforcement_note: String,
    pub unavailable_capabilities: Vec<String>,
    pub rules_total: usize,
    pub rules_enabled: usize,
    pub policy_id: String,
    pub policy_version: u32,
    pub tier: String,
    pub analysis_sources: Vec<String>,
    pub ai: String,
    /// A–F bundle summary, when configured.
    pub nexus: Option<String>,
    pub storage: StorageStats,
    pub metrics: EventMetricsSnapshot,
    pub dead_letters: usize,
    pub evaluated: u64,
    pub blocked: u64,
    pub held: u64,
    pub allowed: u64,
    pub session_analysis_failures: u64,
    pub device: Option<DeviceInfo>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PlatformInfo {
    pub os: String,
    pub arch: String,
    pub engine_version: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Diagnostics {
    pub integrity: String,
    pub audit: AuditChainStatus,
    pub schema_version: i64,
    pub queue: QueueStats,
    pub dead_letters: Vec<DeadLetterEntry>,
    /// NEXUS bundle summary, when loaded for this process.
    pub nexus: Option<String>,
    pub platform: PlatformInfo,
    pub redaction_keys: Vec<String>,
    pub unavailable_capabilities: Vec<String>,
    pub notes: Vec<String>,
}
