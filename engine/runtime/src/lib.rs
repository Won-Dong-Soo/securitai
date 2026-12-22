//! Securitai Security — engine composition root.
//!
//! This crate is the only place that wires the event, rule, risk, policy and
//! storage modules together. Everything below it stays independently testable,
//! and every platform agent (macOS now, Windows/Linux later) drives this same
//! [`SecurityEngine`] instead of reimplementing the pipeline.
//!
//! Phase 1 scope note: decisions are **recorded, not enforced**. There is no
//! OS hook here, so `EnforcementMode::Enforce` is refused at bootstrap rather
//! than pretending to block anything.

mod adaptive;
pub mod engine;
pub mod replay;
pub mod sbom;
pub mod source_context;
pub mod status;
pub mod surface;
pub mod transaction;
pub mod zeroday;

pub use engine::{
    ContainmentExpiry, CounterfactualFlip, CounterfactualReport, EvaluatedEvent, IngestSummary,
    SecurityEngine, DEFAULT_POLICY_ID, VERSION,
};
pub use replay::{rules_digest, DecisionFingerprint, ReplayReport};
pub use securitai_core::EngineConfig;
pub use source_context::{
    discover_listener, ListenerProcess, SourceContext, SourceContextAnalyzer, SourceContextError,
    SourceContextReport, SourceGrounding, SourceOrigin, SOURCE_CONTEXT_ANALYZER_ID,
};
pub use status::{Diagnostics, PlatformInfo, StatusSnapshot};
pub use surface::{scan as scan_surface, SurfaceFinding, SurfaceReport};
pub use transaction::{Direction, DirectionOutcome, ProxyMode, TlsMode, TransactionMeta};
pub use zeroday::{
    InvariantLayer, InvariantStatus, ProbeResult, SelfCheckReport, ZeroDayMetrics, ZeroDayPosture,
};

pub use securitai_policy::{
    Entitlement, FreeEntitlement, PolicyDecision, PolicyOutcome, StaticEntitlement,
};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum EngineError {
    #[error(transparent)]
    Storage(#[from] securitai_storage::StorageError),
    #[error(transparent)]
    Rules(#[from] securitai_rules::RuleError),
    #[error(transparent)]
    RuleLoad(#[from] securitai_rules::RuleLoadError),
    #[error(transparent)]
    Policy(#[from] securitai_policy::PolicyError),
    #[error("invalid event: {0}")]
    InvalidEvent(#[from] securitai_core::EventValidationError),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error(
        "enforcement mode '{0}' is not implemented in this phase; the engine only runs in observe mode"
    )]
    EnforcementUnavailable(String),
    #[error("path '{0}' is not a regular file")]
    NotAFile(String),
    #[error("entitlement denied: {0}")]
    EntitlementDenied(String),
    #[error("AI-only mode requires at least one verified, executable AI model")]
    AiOnlyUnavailable,
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("containment failed: {0}")]
    Containment(String),
    #[error("virtual patch error: {0}")]
    VirtualPatch(String),
    #[error("source context error: {0}")]
    SourceContext(String),
    #[error(
        "detection '{0}' has no decision fingerprint; it predates decision replay and cannot be replayed"
    )]
    NoFingerprint(String),
}
