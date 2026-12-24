//! Securitai Security — local SQLite storage.
//!
//! * one connection guarded by a mutex (a local agent has a small, well-known
//!   workload; SQLite WAL plus a busy timeout is sufficient and keeps the
//!   failure modes simple),
//! * versioned migrations driven by `PRAGMA user_version` **and** recorded in
//!   `schema_migrations`,
//! * every multi-table write inside a transaction,
//! * a hash-chained audit log that detects tampering,
//! * retention pruning and a JSON export,
//! * an explicit corruption-recovery procedure.

pub mod audit;
pub mod crypto;
pub mod export;
pub mod records;
pub mod storage;
pub mod transactions;

pub use audit::{AuditChainStatus, AuditEntry, AuditPin};
pub use export::ExportSummary;
pub use records::{
    AnalystFeedbackRecord, BreakGlassTokenRecord, CircuitStateRecord, ContainmentRecord,
    ContainmentSummary, ContextTimelineRow, DecisionCursor, DecisionExplanation, DecisionFilter,
    DetectionRecord, DeviceInfo, FleetBlockedHash, HttpMessageRecord, IncidentRecord,
    LicenseCacheEntry, ModelInferenceRecord, ModelRegistryEntry, PlaybookRunRecord,
    QuarantinedFileRecord, RecentDecision, RecoveryMetrics, StorageStats, StoredDetection,
    StoredEvent, TransactionFilter, TransactionRecord, TransactionSummary, VirtualPatchRecord,
};
pub use storage::{Storage, StorageError, SUPPORTED_SCHEMA_VERSION};
